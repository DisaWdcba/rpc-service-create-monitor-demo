#!/usr/bin/env python3
r"""
Monitor Windows service creation and find the initiating process.

The important bit: service creation is performed by services.exe after a client
talks to the Service Control Manager over RPC. Registry callbacks and registry
events therefore see services.exe. This monitor attributes service creation at
the RPC boundary instead:

  caller.exe -> RPC(SCMR / \PIPE\svcctl) -> services.exe -> registry/service DB

It correlates:
  - Microsoft-Windows-RPC ETW Event ID 5, RpcClientCallStart
  - SCMR interface UUID 367ABB81-9844-35F1-AD32-98F038001003
  - RCreateServiceW opnum 12 and RCreateServiceWOW64W opnum 45
  - System Event Log ID 7045 from Service Control Manager
  - HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName> registry values

Run from an elevated terminal:
  python service_create_monitor.py

Optional JSONL:
  python service_create_monitor.py --jsonl service_creates.jsonl

Local attribution caveat:
  For remote service creation, the target host cannot reliably know the remote
  process PID. This script can still report the local RPC client for local
  CreateService calls and the created service details from 7045/registry.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import json
import os
import queue
import re
import shutil
import signal
import sys
import threading
import time
import uuid
import winreg
import xml.etree.ElementTree as ET
from collections import deque
from ctypes import wintypes
from typing import Any

try:
    import psutil
except ImportError:
    psutil = None

try:
    import win32evtlog
except ImportError:
    win32evtlog = None


RPC_PROVIDER_GUID = "{6ad52b32-d609-4be9-ae07-ce8dae937e39}"
SCMR_INTERFACE_UUID = "367abb81-9844-35f1-ad32-98f038001003"
SCMR_ENDPOINT_HINT = "svcctl"
CREATE_SERVICE_OPNUMS = {12, 45}
SYSTEM_7045_QUERY = (
    "*[System[Provider[@Name='Service Control Manager'] and EventID=7045]]"
)


def local_now() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def filetime_to_unix(filetime: int) -> float:
    return (filetime - 116444736000000000) / 10_000_000


def parse_event_time(value: str | None) -> float | None:
    if not value:
        return None
    value = value.replace("Z", "+00:00")
    if "." in value:
        head, tail = value.split(".", 1)
        tz = ""
        if "+" in tail:
            frac, tz = tail.split("+", 1)
            tz = "+" + tz
        elif "-" in tail:
            frac, tz = tail.split("-", 1)
            tz = "-" + tz
        else:
            frac = tail
        value = f"{head}.{frac[:6]}{tz}"
    try:
        return dt.datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


def strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def event_xml_to_dict(xml_text: str) -> dict[str, Any]:
    root = ET.fromstring(xml_text)
    system: dict[str, Any] = {}
    data: dict[str, Any] = {}

    for elem in root.iter():
        name = strip_ns(elem.tag)
        if name == "Provider":
            system["ProviderName"] = elem.attrib.get("Name")
        elif name == "EventID":
            system["EventID"] = elem.text
        elif name == "EventRecordID":
            system["EventRecordID"] = elem.text
        elif name == "TimeCreated":
            system["TimeCreated"] = elem.attrib.get("SystemTime")
        elif name == "Data":
            key = elem.attrib.get("Name")
            if key:
                data[key] = elem.text or ""

    return {"system": system, "event_data": data}


def snapshot_process(pid: int) -> dict[str, Any]:
    info: dict[str, Any] = {"pid": pid}
    if psutil is None:
        return info

    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            info.update(
                {
                    "name": proc.name(),
                    "exe": proc.exe(),
                    "cmdline": proc.cmdline(),
                    "username": proc.username(),
                    "create_time": proc.create_time(),
                }
            )
    except Exception as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"
    return info


def reg_value_to_jsonable(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, tuple):
        return list(value)
    return value


def read_service_registry(service_name: str) -> dict[str, Any]:
    subkey = rf"SYSTEM\CurrentControlSet\Services\{service_name}"
    result: dict[str, Any] = {
        "path": rf"HKLM\{subkey}",
        "values": {},
        "parameters": {},
    }
    wanted = {
        "DisplayName",
        "ImagePath",
        "ObjectName",
        "Type",
        "Start",
        "ErrorControl",
        "Description",
        "DependOnService",
        "DependOnGroup",
    }

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
            index = 0
            while True:
                try:
                    name, value, reg_type = winreg.EnumValue(key, index)
                except OSError:
                    break
                if name in wanted:
                    result["values"][name] = {
                        "value": reg_value_to_jsonable(value),
                        "type": reg_type,
                    }
                index += 1
    except FileNotFoundError:
        result["error"] = "service registry key not found"
        return result
    except PermissionError as exc:
        result["error"] = f"permission denied: {exc}"
        return result

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey + r"\Parameters") as key:
            index = 0
            while True:
                try:
                    name, value, reg_type = winreg.EnumValue(key, index)
                except OSError:
                    break
                if name in {"ServiceDll", "ServiceMain", "ServiceManifest"}:
                    result["parameters"][name] = {
                        "value": reg_value_to_jsonable(value),
                        "type": reg_type,
                    }
                index += 1
    except FileNotFoundError:
        pass
    except PermissionError as exc:
        result["parameters_error"] = f"permission denied: {exc}"

    return result


def registry_string(registry_info: dict[str, Any], name: str) -> str | None:
    item = registry_info.get("values", {}).get(name)
    if isinstance(item, dict) and isinstance(item.get("value"), str):
        return item["value"]
    return None


def registry_parameter_string(registry_info: dict[str, Any], name: str) -> str | None:
    item = registry_info.get("parameters", {}).get(name)
    if isinstance(item, dict) and isinstance(item.get("value"), str):
        return item["value"]
    return None


def expand_windows_path(path: str | None) -> str | None:
    if not path:
        return path

    value = os.path.expandvars(path.strip())
    system_root = os.environ.get("SystemRoot", r"C:\Windows")

    for prefix in ("\\??\\", "\\\\??\\", "\\??", "\\\\??"):
        if value.startswith(prefix):
            value = value[len(prefix) :]
            break

    low = value.lower()
    if low.startswith("\\systemroot\\\\") or low.startswith("\\systemroot\\"):
        value = system_root + value[len(r"\SystemRoot") :]
    elif low.startswith(r"system32\\") or low.startswith(r"system32\\"):
        value = os.path.join(system_root, value)

    return value


def command_line_to_argv(command_line: str) -> list[str]:
    argc = ctypes.c_int(0)
    shell32 = ctypes.windll.shell32
    shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
    argv = shell32.CommandLineToArgvW(wintypes.LPCWSTR(command_line), ctypes.byref(argc))
    if not argv:
        return []
    try:
        return [argv[i] for i in range(argc.value)]
    finally:
        ctypes.windll.kernel32.LocalFree(argv)


def extract_file_from_image_path(image_path: str | None) -> str | None:
    if not image_path:
        return None

    expanded = expand_windows_path(image_path)
    if not expanded:
        return None
    stripped = expanded.strip()

    if stripped.startswith('"'):
        end = stripped.find('"', 1)
        candidate = stripped[1:end] if end > 1 else stripped.strip('"')
    else:
        match = re.match(
            r"^(.+?\.(?:exe|sys|dll|com|bat|cmd))(?:\s|$)",
            stripped,
            flags=re.IGNORECASE,
        )
        if match:
            candidate = match.group(1)
        else:
            argv = command_line_to_argv(stripped)
            candidate = argv[0] if argv else stripped.split(" ", 1)[0]

    candidate = expand_windows_path(candidate)
    if candidate and not os.path.isabs(candidate):
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
        system32_candidate = os.path.join(
            os.environ.get("SystemRoot", r"C:\Windows"), "System32", candidate
        )
        if os.path.exists(system32_candidate):
            return system32_candidate
    return candidate


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wintypes.ULONG),
        ("ProviderId", wintypes.ULONG),
        ("HistoricalContext", ctypes.c_ulonglong),
        ("TimeStamp", ctypes.c_longlong),
        ("Guid", GUID),
        ("ClientContext", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
    ]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [
        ("Wnode", WNODE_HEADER),
        ("BufferSize", wintypes.ULONG),
        ("MinimumBuffers", wintypes.ULONG),
        ("MaximumBuffers", wintypes.ULONG),
        ("MaximumFileSize", wintypes.ULONG),
        ("LogFileMode", wintypes.ULONG),
        ("FlushTimer", wintypes.ULONG),
        ("EnableFlags", wintypes.ULONG),
        ("AgeLimit", wintypes.LONG),
        ("NumberOfBuffers", wintypes.ULONG),
        ("FreeBuffers", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("BuffersWritten", wintypes.ULONG),
        ("LogBuffersLost", wintypes.ULONG),
        ("RealTimeBuffersLost", wintypes.ULONG),
        ("LoggerThreadId", wintypes.HANDLE),
        ("LogFileNameOffset", wintypes.ULONG),
        ("LoggerNameOffset", wintypes.ULONG),
    ]


class EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Id", wintypes.USHORT),
        ("Version", ctypes.c_ubyte),
        ("Channel", ctypes.c_ubyte),
        ("Level", ctypes.c_ubyte),
        ("Opcode", ctypes.c_ubyte),
        ("Task", wintypes.USHORT),
        ("Keyword", ctypes.c_ulonglong),
    ]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", wintypes.USHORT),
        ("HeaderType", wintypes.USHORT),
        ("Flags", wintypes.USHORT),
        ("EventProperty", wintypes.USHORT),
        ("ThreadId", wintypes.ULONG),
        ("ProcessId", wintypes.ULONG),
        ("TimeStamp", ctypes.c_longlong),
        ("ProviderId", GUID),
        ("EventDescriptor", EVENT_DESCRIPTOR),
        ("ProcessorTime", ctypes.c_ulonglong),
        ("ActivityId", GUID),
    ]


class ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("ProcessorNumber", ctypes.c_ubyte),
        ("Alignment", ctypes.c_ubyte),
        ("LoggerId", wintypes.USHORT),
    ]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [
        ("EventHeader", EVENT_HEADER),
        ("BufferContext", ETW_BUFFER_CONTEXT),
        ("ExtendedDataCount", wintypes.USHORT),
        ("UserDataLength", wintypes.USHORT),
        ("ExtendedData", wintypes.LPVOID),
        ("UserData", wintypes.LPVOID),
        ("UserContext", wintypes.LPVOID),
    ]


class EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", wintypes.USHORT),
        ("FieldTypeFlags", wintypes.USHORT),
        ("Version", wintypes.ULONG),
        ("ThreadId", wintypes.ULONG),
        ("ProcessId", wintypes.ULONG),
        ("TimeStamp", ctypes.c_longlong),
        ("Guid", GUID),
        ("ClientContext", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
    ]


class EVENT_TRACE(ctypes.Structure):
    _fields_ = [
        ("Header", EVENT_TRACE_HEADER),
        ("InstanceId", wintypes.ULONG),
        ("ParentInstanceId", wintypes.ULONG),
        ("ParentGuid", GUID),
        ("MofData", wintypes.LPVOID),
        ("MofLength", wintypes.ULONG),
        ("ClientContext", wintypes.ULONG),
    ]


class SYSTEMTIME(ctypes.Structure):
    _fields_ = [
        ("wYear", wintypes.WORD),
        ("wMonth", wintypes.WORD),
        ("wDayOfWeek", wintypes.WORD),
        ("wDay", wintypes.WORD),
        ("wHour", wintypes.WORD),
        ("wMinute", wintypes.WORD),
        ("wSecond", wintypes.WORD),
        ("wMilliseconds", wintypes.WORD),
    ]


class TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Bias", wintypes.LONG),
        ("StandardName", wintypes.WCHAR * 32),
        ("StandardDate", SYSTEMTIME),
        ("StandardBias", wintypes.LONG),
        ("DaylightName", wintypes.WCHAR * 32),
        ("DaylightDate", SYSTEMTIME),
        ("DaylightBias", wintypes.LONG),
    ]


class TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wintypes.ULONG),
        ("Version", wintypes.ULONG),
        ("ProviderVersion", wintypes.ULONG),
        ("NumberOfProcessors", wintypes.ULONG),
        ("EndTime", ctypes.c_longlong),
        ("TimerResolution", wintypes.ULONG),
        ("MaximumFileSize", wintypes.ULONG),
        ("LogFileMode", wintypes.ULONG),
        ("BuffersWritten", wintypes.ULONG),
        ("StartBuffers", wintypes.ULONG),
        ("PointerSize", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("CpuSpeedInMHz", wintypes.ULONG),
        ("LoggerName", wintypes.LPWSTR),
        ("LogFileName", wintypes.LPWSTR),
        ("TimeZone", TIME_ZONE_INFORMATION),
        ("BootTime", ctypes.c_longlong),
        ("PerfFreq", ctypes.c_longlong),
        ("StartTime", ctypes.c_longlong),
        ("ReservedFlags", wintypes.ULONG),
        ("BuffersLost", wintypes.ULONG),
    ]


EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_RECORD))


class EVENT_TRACE_LOGFILEW(ctypes.Structure):
    _fields_ = [
        ("LogFileName", wintypes.LPWSTR),
        ("LoggerName", wintypes.LPWSTR),
        ("CurrentTime", ctypes.c_longlong),
        ("BuffersRead", wintypes.ULONG),
        ("ProcessTraceMode", wintypes.ULONG),
        ("CurrentEvent", EVENT_TRACE),
        ("LogfileHeader", TRACE_LOGFILE_HEADER),
        ("BufferCallback", wintypes.LPVOID),
        ("BufferSize", wintypes.ULONG),
        ("Filled", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("EventRecordCallback", EVENT_RECORD_CALLBACK),
        ("IsKernelTrace", wintypes.ULONG),
        ("Context", wintypes.LPVOID),
    ]


def guid_from_string(value: str) -> GUID:
    u = uuid.UUID(value)
    raw = u.bytes_le
    guid = GUID()
    ctypes.memmove(ctypes.byref(guid), raw, 16)
    return guid


def guid_to_string(value: GUID) -> str:
    return str(
        uuid.UUID(
            fields=(
                int(value.Data1),
                int(value.Data2),
                int(value.Data3),
                int(value.Data4[0]),
                int(value.Data4[1]),
                int.from_bytes(bytes(value.Data4[2:8]), "big"),
            )
        )
    ).lower()


def parse_utf16z(data: bytes, offset: int) -> tuple[str, int]:
    end = offset
    while end + 1 < len(data):
        if data[end] == 0 and data[end + 1] == 0:
            return data[offset:end].decode("utf-16le", errors="replace"), end + 2
        end += 2
    return data[offset:].decode("utf-16le", errors="replace"), len(data)


def parse_rpc_payload(data: bytes) -> dict[str, Any] | None:
    if len(data) < 24:
        return None
    try:
        interface_uuid = uuid.UUID(bytes_le=data[0:16])
        procnum = int.from_bytes(data[16:20], "little", signed=False)
        protocol = int.from_bytes(data[20:24], "little", signed=False)
        offset = 24
        network_address, offset = parse_utf16z(data, offset)
        endpoint, offset = parse_utf16z(data, offset)
        options, _ = parse_utf16z(data, offset)
        return {
            "interface_uuid": str(interface_uuid).lower(),
            "procnum": procnum,
            "protocol": protocol,
            "network_address": network_address,
            "endpoint": endpoint,
            "options": options,
        }
    except Exception:
        return None


class PROPERTY_DATA_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("PropertyName", ctypes.c_ulonglong),
        ("ArrayIndex", wintypes.ULONG),
        ("Reserved", wintypes.ULONG),
    ]


class TdhRpcReader:
    ULONG_MAX = 0xFFFFFFFF

    def __init__(self) -> None:
        self.tdh = ctypes.WinDLL("tdh", use_last_error=True)
        self.tdh.TdhGetPropertySize.argtypes = [
            ctypes.POINTER(EVENT_RECORD),
            wintypes.ULONG,
            wintypes.LPVOID,
            wintypes.ULONG,
            ctypes.POINTER(PROPERTY_DATA_DESCRIPTOR),
            ctypes.POINTER(wintypes.ULONG),
        ]
        self.tdh.TdhGetPropertySize.restype = wintypes.ULONG
        self.tdh.TdhGetProperty.argtypes = [
            ctypes.POINTER(EVENT_RECORD),
            wintypes.ULONG,
            wintypes.LPVOID,
            wintypes.ULONG,
            ctypes.POINTER(PROPERTY_DATA_DESCRIPTOR),
            wintypes.ULONG,
            ctypes.c_void_p,
        ]
        self.tdh.TdhGetProperty.restype = wintypes.ULONG

    def _raw_property(
        self, record_ptr: ctypes.POINTER(EVENT_RECORD), name: str
    ) -> bytes | None:
        name_buf = ctypes.create_unicode_buffer(name)
        desc = PROPERTY_DATA_DESCRIPTOR()
        desc.PropertyName = ctypes.cast(name_buf, ctypes.c_void_p).value or 0
        desc.ArrayIndex = self.ULONG_MAX
        desc.Reserved = 0

        size = wintypes.ULONG(0)
        status = self.tdh.TdhGetPropertySize(
            record_ptr, 0, None, 1, ctypes.byref(desc), ctypes.byref(size)
        )
        if status != 0 or size.value == 0:
            return None

        buf = ctypes.create_string_buffer(size.value)
        status = self.tdh.TdhGetProperty(
            record_ptr, 0, None, 1, ctypes.byref(desc), size, buf
        )
        if status != 0:
            return None
        return bytes(buf.raw[: size.value])

    def string_property(
        self, record_ptr: ctypes.POINTER(EVENT_RECORD), name: str
    ) -> str:
        raw = self._raw_property(record_ptr, name)
        if not raw:
            return ""
        return raw.decode("utf-16le", errors="replace").rstrip("\x00")

    def uint32_property(
        self, record_ptr: ctypes.POINTER(EVENT_RECORD), name: str
    ) -> int | None:
        raw = self._raw_property(record_ptr, name)
        if not raw or len(raw) < 4:
            return None
        return int.from_bytes(raw[:4], "little", signed=False)

    def guid_property(
        self, record_ptr: ctypes.POINTER(EVENT_RECORD), name: str
    ) -> str | None:
        raw = self._raw_property(record_ptr, name)
        if not raw or len(raw) < 16:
            return None
        return str(uuid.UUID(bytes_le=raw[:16])).lower()

    def read_rpc_event(
        self, record_ptr: ctypes.POINTER(EVENT_RECORD)
    ) -> dict[str, Any] | None:
        interface_uuid = self.guid_property(record_ptr, "InterfaceUuid")
        procnum = self.uint32_property(record_ptr, "ProcNum")
        protocol = self.uint32_property(record_ptr, "Protocol")
        if interface_uuid is None or procnum is None:
            return None
        return {
            "interface_uuid": interface_uuid,
            "procnum": procnum,
            "protocol": protocol,
            "network_address": self.string_property(record_ptr, "NetworkAddress"),
            "endpoint": self.string_property(record_ptr, "Endpoint"),
            "options": self.string_property(record_ptr, "Options"),
        }


class RpcEtwMonitor:
    WNODE_FLAG_TRACED_GUID = 0x00020000
    EVENT_TRACE_REAL_TIME_MODE = 0x00000100
    PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
    PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
    EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
    EVENT_TRACE_CONTROL_STOP = 1
    TRACE_LEVEL_VERBOSE = 5
    ERROR_ALREADY_EXISTS = 183
    INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF

    def __init__(
        self,
        output_queue: "queue.Queue[dict[str, Any]]",
        *,
        session_name: str = "CodexServiceCreateRpcTrace",
        debug_rpc: bool = False,
        debug_all_rpc: bool = False,
        debug_pids: set[int] | None = None,
        debug_process_names: set[str] | None = None,
    ) -> None:
        self.output_queue = output_queue
        self.session_name = session_name
        self.debug_rpc = debug_rpc
        self.debug_all_rpc = debug_all_rpc
        self.debug_pids = debug_pids or set()
        self.debug_process_names = {name.lower() for name in (debug_process_names or set())}
        self.advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self.session_handle = ctypes.c_ulonglong(0)
        self.trace_handle = ctypes.c_ulonglong(0)
        self._callback = EVENT_RECORD_CALLBACK(self._event_record_callback)
        self._tdh_reader = TdhRpcReader()
        self._thread: threading.Thread | None = None
        self._stopping = threading.Event()
        self._configure_api()

    def _configure_api(self) -> None:
        self.advapi32.StartTraceW.argtypes = [
            ctypes.POINTER(ctypes.c_ulonglong),
            wintypes.LPCWSTR,
            ctypes.POINTER(EVENT_TRACE_PROPERTIES),
        ]
        self.advapi32.StartTraceW.restype = wintypes.ULONG

        self.advapi32.ControlTraceW.argtypes = [
            ctypes.c_ulonglong,
            wintypes.LPCWSTR,
            ctypes.POINTER(EVENT_TRACE_PROPERTIES),
            wintypes.ULONG,
        ]
        self.advapi32.ControlTraceW.restype = wintypes.ULONG

        self.advapi32.EnableTraceEx2.argtypes = [
            ctypes.c_ulonglong,
            ctypes.POINTER(GUID),
            wintypes.ULONG,
            ctypes.c_ubyte,
            ctypes.c_ulonglong,
            ctypes.c_ulonglong,
            wintypes.ULONG,
            wintypes.LPVOID,
        ]
        self.advapi32.EnableTraceEx2.restype = wintypes.ULONG

        self.advapi32.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
        self.advapi32.OpenTraceW.restype = ctypes.c_ulonglong

        self.advapi32.ProcessTrace.argtypes = [
            ctypes.POINTER(ctypes.c_ulonglong),
            wintypes.ULONG,
            wintypes.LPVOID,
            wintypes.LPVOID,
        ]
        self.advapi32.ProcessTrace.restype = wintypes.ULONG

        self.advapi32.CloseTrace.argtypes = [ctypes.c_ulonglong]
        self.advapi32.CloseTrace.restype = wintypes.ULONG

    def _new_properties_buffer(self) -> ctypes.Array[ctypes.c_char]:
        name_bytes = (len(self.session_name) + 1) * ctypes.sizeof(wintypes.WCHAR)
        size = ctypes.sizeof(EVENT_TRACE_PROPERTIES) + name_bytes + 2
        buf = ctypes.create_string_buffer(size)
        props = ctypes.cast(buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES)).contents
        props.Wnode.BufferSize = size
        props.Wnode.Flags = self.WNODE_FLAG_TRACED_GUID
        props.BufferSize = 64
        props.MinimumBuffers = 5
        props.MaximumBuffers = 64
        props.LogFileMode = self.EVENT_TRACE_REAL_TIME_MODE
        props.FlushTimer = 1
        props.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
        ctypes.memmove(
            ctypes.addressof(buf) + props.LoggerNameOffset,
            ctypes.create_unicode_buffer(self.session_name),
            name_bytes,
        )
        return buf

    def start(self) -> None:
        props_buf = self._new_properties_buffer()
        props = ctypes.cast(props_buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES))
        status = self.advapi32.StartTraceW(
            ctypes.byref(self.session_handle), self.session_name, props
        )
        if status == self.ERROR_ALREADY_EXISTS:
            self.stop_existing_session()
            self.session_handle = ctypes.c_ulonglong(0)
            props_buf = self._new_properties_buffer()
            props = ctypes.cast(props_buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES))
            status = self.advapi32.StartTraceW(
                ctypes.byref(self.session_handle), self.session_name, props
            )
        if status != 0:
            raise OSError(status, f"StartTraceW failed with Win32 error {status}")

        provider_guid = guid_from_string(RPC_PROVIDER_GUID)
        status = self.advapi32.EnableTraceEx2(
            self.session_handle,
            ctypes.byref(provider_guid),
            self.EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            self.TRACE_LEVEL_VERBOSE,
            0xFFFFFFFFFFFFFFFF,
            0,
            0,
            None,
        )
        if status != 0:
            self.stop()
            raise OSError(status, f"EnableTraceEx2 failed with Win32 error {status}")

        logfile = EVENT_TRACE_LOGFILEW()
        logfile.LoggerName = ctypes.c_wchar_p(self.session_name)
        logfile.ProcessTraceMode = (
            self.PROCESS_TRACE_MODE_REAL_TIME | self.PROCESS_TRACE_MODE_EVENT_RECORD
        )
        logfile.EventRecordCallback = self._callback

        raw_handle = self.advapi32.OpenTraceW(ctypes.byref(logfile))
        self.trace_handle = ctypes.c_ulonglong(raw_handle)
        if self.trace_handle.value == self.INVALID_PROCESSTRACE_HANDLE:
            self.stop()
            err = ctypes.get_last_error()
            raise OSError(err, f"OpenTraceW failed with Win32 error {err}")

        self._thread = threading.Thread(target=self._process_trace, daemon=True)
        self._thread.start()

    def stop_existing_session(self) -> None:
        props_buf = self._new_properties_buffer()
        props = ctypes.cast(props_buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES))
        self.advapi32.ControlTraceW(
            0, self.session_name, props, self.EVENT_TRACE_CONTROL_STOP
        )

    def stop(self) -> None:
        if self._stopping.is_set():
            return
        self._stopping.set()
        if self.trace_handle.value:
            self.advapi32.CloseTrace(self.trace_handle)
        props_buf = self._new_properties_buffer()
        props = ctypes.cast(props_buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES))
        self.advapi32.ControlTraceW(
            self.session_handle,
            self.session_name,
            props,
            self.EVENT_TRACE_CONTROL_STOP,
        )
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    def _process_trace(self) -> None:
        handles = (ctypes.c_ulonglong * 1)(self.trace_handle.value)
        self.advapi32.ProcessTrace(handles, 1, None, None)

    def _event_record_callback(self, record_ptr: ctypes.POINTER(EVENT_RECORD)) -> None:
        try:
            record = record_ptr.contents
            event_id = int(record.EventHeader.EventDescriptor.Id)
            if event_id not in {5, 6}:
                return
            payload = self._tdh_reader.read_rpc_event(record_ptr)
            if not payload and record.UserData and record.UserDataLength >= 24:
                data = ctypes.string_at(record.UserData, record.UserDataLength)
                payload = parse_rpc_payload(data)
            if not payload:
                return

            interface_uuid = payload["interface_uuid"]
            procnum = int(payload["procnum"])
            endpoint = (payload.get("endpoint") or "").lower()
            activity_id = guid_to_string(record.EventHeader.ActivityId)
            pid = int(record.EventHeader.ProcessId)
            process = snapshot_process(pid)
            process_name = (process.get("name") or "").lower()
            debug_filter_ok = (
                not self.debug_pids
                and not self.debug_process_names
                or pid in self.debug_pids
                or process_name in self.debug_process_names
            )

            if self.debug_all_rpc and debug_filter_ok:
                self.output_queue.put(
                    {
                        "type": "debug_all_rpc",
                        "event_id": event_id,
                        "pid": pid,
                        "process": process,
                        "activity_id": activity_id,
                        "interface_uuid": interface_uuid,
                        "procnum": procnum,
                        "endpoint": payload.get("endpoint"),
                        "network_address": payload.get("network_address"),
                    }
                )

            is_scmr = interface_uuid == SCMR_INTERFACE_UUID
            is_create_service = procnum in CREATE_SERVICE_OPNUMS
            endpoint_ok = not endpoint or SCMR_ENDPOINT_HINT in endpoint

            if event_id == 5 and is_scmr:
                self.output_queue.put(
                    {
                        "type": "rpc_scmr_candidate",
                        "seen_ts": time.time(),
                        "event_id": event_id,
                        "pid": pid,
                        "thread_id": int(record.EventHeader.ThreadId),
                        "process": process,
                        "activity_id": activity_id,
                        "provider_time_unix": filetime_to_unix(
                            int(record.EventHeader.TimeStamp)
                        ),
                        "interface_uuid": interface_uuid,
                        "procnum": procnum,
                        "protocol": payload.get("protocol"),
                        "network_address": payload.get("network_address"),
                        "endpoint": payload.get("endpoint"),
                        "options": payload.get("options"),
                    }
                )

            if not (is_scmr and is_create_service and endpoint_ok):
                if self.debug_rpc and is_scmr and debug_filter_ok:
                    self.output_queue.put(
                        {
                            "type": "debug_rpc",
                            "event_id": event_id,
                            "pid": int(record.EventHeader.ProcessId),
                            "activity_id": activity_id,
                            "procnum": procnum,
                            "endpoint": payload.get("endpoint"),
                            "interface_uuid": interface_uuid,
                        }
                    )
                return

            if event_id == 6:
                if self.debug_rpc and debug_filter_ok:
                    self.output_queue.put(
                        {
                            "type": "debug_scmr_server",
                            "event_id": event_id,
                            "pid": pid,
                            "process": process,
                            "activity_id": activity_id,
                            "procnum": procnum,
                            "endpoint": payload.get("endpoint"),
                            "interface_uuid": interface_uuid,
                        }
                    )
                return
            self.output_queue.put(
                {
                    "type": "rpc_create_service",
                    "seen_ts": time.time(),
                    "event_id": event_id,
                    "pid": pid,
                    "thread_id": int(record.EventHeader.ThreadId),
                    "activity_id": activity_id,
                    "provider_time_unix": filetime_to_unix(
                        int(record.EventHeader.TimeStamp)
                    ),
                    "interface_uuid": interface_uuid,
                    "procnum": procnum,
                    "protocol": payload.get("protocol"),
                    "network_address": payload.get("network_address"),
                    "endpoint": payload.get("endpoint"),
                    "options": payload.get("options"),
                    "process": process,
                }
            )
        except Exception as exc:
            self.output_queue.put(
                {"type": "error", "source": "rpc_callback", "error": repr(exc)}
            )


class ServiceCreateCorrelator:
    def __init__(self, window_seconds: float) -> None:
        self.window_seconds = window_seconds
        self.rpc_events: deque[dict[str, Any]] = deque()
        self.rpc_candidates: deque[dict[str, Any]] = deque()
        self.rpc_server_events: deque[dict[str, Any]] = deque()
        self.lock = threading.Lock()

    def add_rpc_event(self, event: dict[str, Any], *, candidate: bool = False) -> None:
        with self.lock:
            if candidate:
                self.rpc_candidates.append(event)
            else:
                self.rpc_events.append(event)
            self._prune_locked(time.time())

    def add_rpc_server_event(self, event: dict[str, Any]) -> None:
        with self.lock:
            self.rpc_server_events.append(event)
            self._prune_locked(time.time())

    def _prune_locked(self, now: float) -> None:
        cutoff = now - max(self.window_seconds * 4, 60)
        while self.rpc_events and float(self.rpc_events[0].get("seen_ts", 0)) < cutoff:
            self.rpc_events.popleft()
        while self.rpc_candidates and float(self.rpc_candidates[0].get("seen_ts", 0)) < cutoff:
            self.rpc_candidates.popleft()
        while self.rpc_server_events and float(self.rpc_server_events[0].get("seen_ts", 0)) < cutoff:
            self.rpc_server_events.popleft()

    def match(self, service_event_ts: float | None) -> dict[str, Any] | None:
        now = time.time()
        target_ts = service_event_ts or now
        with self.lock:
            self._prune_locked(now)
            candidates: list[tuple[float, dict[str, Any]]] = []
            for event in self.rpc_events:
                seen_ts = float(event.get("seen_ts", 0))
                delta = target_ts - seen_ts
                if -3 <= delta <= self.window_seconds:
                    score = abs(delta)
                    if event.get("used"):
                        score += 10
                    candidates.append((score, event))

            if not candidates:
                return None

            candidates.sort(key=lambda item: item[0])
            best = candidates[0][1]
            best["used"] = True
            matched = dict(best)
            matched["delta_seconds"] = round(
                target_ts - float(best.get("seen_ts", 0)), 3
            )
            return matched

    def match_via_server_activity(
        self, service_event_ts: float | None
    ) -> dict[str, Any] | None:
        now = time.time()
        target_ts = service_event_ts or now
        with self.lock:
            self._prune_locked(now)
            server_candidates: list[tuple[float, dict[str, Any]]] = []
            for event in self.rpc_server_events:
                seen_ts = float(event.get("seen_ts", 0))
                delta = target_ts - seen_ts
                if -3 <= delta <= self.window_seconds:
                    server_candidates.append((abs(delta), event))
            server_candidates.sort(key=lambda item: item[0])

            for _score, server_event in server_candidates:
                activity_id = server_event.get("activity_id")
                if not activity_id:
                    continue
                client_candidates = []
                for candidate in self.rpc_candidates:
                    if candidate.get("activity_id") != activity_id:
                        continue
                    proc_name = (
                        candidate.get("process", {}).get("name", "") or ""
                    ).lower()
                    if proc_name in {"services.exe", "lsass.exe"}:
                        continue
                    client_candidates.append(candidate)

                if not client_candidates:
                    continue

                client_candidates.sort(
                    key=lambda item: abs(
                        float(server_event.get("seen_ts", 0))
                        - float(item.get("seen_ts", 0))
                    )
                )
                best = dict(client_candidates[0])
                best["rpc_server_event"] = server_event
                best["delta_seconds"] = round(
                    target_ts - float(best.get("seen_ts", 0)), 3
                )
                best["attribution_method"] = "server_activity_id"
                return best

            return None

    def candidates(
        self, service_event_ts: float | None, *, limit: int = 8
    ) -> list[dict[str, Any]]:
        now = time.time()
        target_ts = service_event_ts or now
        with self.lock:
            self._prune_locked(now)
            scored: list[tuple[float, dict[str, Any]]] = []
            for event in self.rpc_candidates:
                seen_ts = float(event.get("seen_ts", 0))
                delta = target_ts - seen_ts
                if -3 <= delta <= self.window_seconds:
                    proc_name = (
                        event.get("process", {}).get("name", "") or ""
                    ).lower()
                    if proc_name in {"services.exe", "lsass.exe"}:
                        continue
                    score = abs(delta)
                    scored.append((score, event))
            scored.sort(key=lambda item: item[0])
            result = []
            seen: set[tuple[int, str, int]] = set()
            for _score, event in scored:
                key = (
                    int(event.get("pid", 0)),
                    str(event.get("interface_uuid", "")),
                    int(event.get("procnum", -1)),
                )
                if key in seen:
                    continue
                seen.add(key)
                copied = dict(event)
                copied["delta_seconds"] = round(
                    target_ts - float(event.get("seen_ts", 0)), 3
                )
                result.append(copied)
                if len(result) >= limit:
                    break
            return result

    def match_nearby_scmr_client(
        self, service_event_ts: float | None
    ) -> dict[str, Any] | None:
        candidates = self.candidates(service_event_ts, limit=8)
        if not candidates:
            return None

        by_pid: dict[int, list[dict[str, Any]]] = {}
        for candidate in candidates:
            try:
                pid = int(candidate.get("pid", 0))
            except (TypeError, ValueError):
                continue
            by_pid.setdefault(pid, []).append(candidate)

        ranked: list[tuple[float, int, dict[str, Any]]] = []
        for pid, items in by_pid.items():
            best = min(
                items,
                key=lambda item: abs(float(item.get("delta_seconds", 9999))),
            )
            proc_name = (best.get("process", {}).get("name", "") or "").lower()
            score = abs(float(best.get("delta_seconds", 9999)))
            if proc_name in {"sc.exe", "powershell.exe", "python.exe", "cmd.exe"}:
                score -= 2
            ranked.append((score, pid, best))

        ranked.sort(key=lambda item: item[0])
        if not ranked:
            return None

        best = dict(ranked[0][2])
        best["attribution_method"] = "scmr_nearby_client"
        best["confidence"] = "medium"
        return best


def drain_rpc_queue(
    rpc_queue: "queue.Queue[dict[str, Any]]",
    correlator: ServiceCreateCorrelator,
    *,
    debug_rpc: bool,
) -> None:
    while True:
        try:
            item = rpc_queue.get_nowait()
        except queue.Empty:
            break

        if item.get("type") == "rpc_create_service":
            correlator.add_rpc_event(item)
            if debug_rpc:
                proc = item.get("process", {})
                print(
                    f"[rpc] pid={item.get('pid')} name={proc.get('name')} "
                    f"opnum={item.get('procnum')} endpoint={item.get('endpoint')} "
                    f"activity={item.get('activity_id')}",
                    flush=True,
                )
        elif item.get("type") == "rpc_scmr_candidate":
            correlator.add_rpc_event(item, candidate=True)
        elif item.get("type") == "debug_all_rpc":
            proc = item.get("process", {})
            if item.get("event_id") == 5:
                candidate = dict(item)
                candidate["type"] = "rpc_candidate"
                candidate["seen_ts"] = time.time()
                correlator.add_rpc_event(candidate, candidate=True)
            print(
                "[rpc-all] "
                f"event_id={item.get('event_id')} pid={item.get('pid')} "
                f"name={proc.get('name')} uuid={item.get('interface_uuid')} "
                f"opnum={item.get('procnum')} endpoint={item.get('endpoint')} "
                f"net={item.get('network_address')} activity={item.get('activity_id')}",
                flush=True,
            )
        elif item.get("type") == "debug_rpc":
            print(f"[rpc-debug] {item}", flush=True)
        elif item.get("type") == "debug_scmr_server":
            item = dict(item)
            item["seen_ts"] = time.time()
            correlator.add_rpc_server_event(item)
            print(f"[rpc-server] {item}", flush=True)
        elif item.get("type") == "error":
            print(f"[rpc-error] {item}", file=sys.stderr, flush=True)


def poll_7045_events(
    *,
    start_ts: float,
    seen_record_ids: set[str],
    max_events: int = 64,
) -> list[dict[str, Any]]:
    if win32evtlog is None:
        raise RuntimeError("pywin32 is required: python -m pip install pywin32")

    handle = win32evtlog.EvtQuery(
        "System", win32evtlog.EvtQueryReverseDirection, SYSTEM_7045_QUERY
    )
    events = win32evtlog.EvtNext(handle, max_events)
    result: list[dict[str, Any]] = []

    for event in events:
        xml_text = win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
        parsed = event_xml_to_dict(xml_text)
        record_id = parsed["system"].get("EventRecordID")
        if not record_id or record_id in seen_record_ids:
            continue

        event_ts = parse_event_time(parsed["system"].get("TimeCreated"))
        if event_ts is not None and event_ts < start_ts - 5:
            continue

        seen_record_ids.add(record_id)
        parsed["event_ts"] = event_ts
        result.append(parsed)

    result.sort(key=lambda item: item.get("event_ts") or time.time())
    return result


def build_service_record(
    event: dict[str, Any],
    correlator: ServiceCreateCorrelator,
    *,
    allow_nearby_attribution: bool = False,
) -> dict[str, Any]:
    data = event["event_data"]
    service_name = data.get("ServiceName") or data.get("param1") or ""
    event_image_path = data.get("ImagePath") or data.get("ServiceFileName") or ""

    registry_info = read_service_registry(service_name) if service_name else {}
    registry_image_path = registry_string(registry_info, "ImagePath")
    service_dll = registry_parameter_string(registry_info, "ServiceDll")
    image_path = registry_image_path or event_image_path

    rpc_match = correlator.match(event.get("event_ts"))
    if not rpc_match:
        rpc_match = correlator.match_via_server_activity(event.get("event_ts"))
    if not rpc_match and allow_nearby_attribution:
        rpc_match = correlator.match_nearby_scmr_client(event.get("event_ts"))
    rpc_candidates = [] if rpc_match else correlator.candidates(event.get("event_ts"))

    return {
        "detected_at": local_now(),
        "event_log_time": event["system"].get("TimeCreated"),
        "event_record_id": event["system"].get("EventRecordID"),
        "service": {
            "name": service_name,
            "display_name": registry_string(registry_info, "DisplayName"),
            "account": data.get("AccountName")
            or registry_string(registry_info, "ObjectName"),
            "start_type": data.get("StartType"),
            "service_type": data.get("ServiceType"),
            "image_path_event": event_image_path,
            "image_path_registry": registry_image_path,
            "image_path": image_path,
            "resolved_file_path": extract_file_from_image_path(image_path),
            "service_dll": service_dll,
            "resolved_service_dll": expand_windows_path(service_dll)
            if service_dll
            else None,
        },
        "registry": registry_info,
        "caller": rpc_match.get("process") if rpc_match else None,
        "rpc": rpc_match,
        "rpc_candidate_callers": rpc_candidates,
        "attribution": rpc_match.get("attribution_method", "matched_rpc_client")
        if rpc_match
        else "no_rpc_match",
    }


def print_record(record: dict[str, Any]) -> None:
    service = record["service"]
    caller = record.get("caller") or {}
    rpc = record.get("rpc") or {}

    print()
    print(f"[{record['detected_at']}] Service created")
    print(f"  Service name : {service.get('name') or '-'}")
    if service.get("display_name"):
        print(f"  Display name : {service['display_name']}")
    print(f"  Registry     : {record.get('registry', {}).get('path') or '-'}")
    print(f"  ImagePath    : {service.get('image_path') or '-'}")
    print(f"  File path    : {service.get('resolved_file_path') or '-'}")
    if service.get("resolved_service_dll"):
        print(f"  ServiceDll   : {service['resolved_service_dll']}")
    if service.get("account"):
        print(f"  Account      : {service['account']}")

    if caller:
        cmdline = caller.get("cmdline")
        cmdline_text = " ".join(cmdline) if isinstance(cmdline, list) else cmdline
        print(
            "  Caller       : "
            f"pid={caller.get('pid')} name={caller.get('name') or '-'} "
            f"exe={caller.get('exe') or '-'}"
        )
        if caller.get("username"):
            print(f"  Caller user  : {caller['username']}")
        if cmdline_text:
            print(f"  Caller cmd   : {cmdline_text}")
    else:
        print("  Caller       : -")

    if rpc:
        method = rpc.get("attribution_method", "exact_create_service_opnum")
        confidence = rpc.get("confidence", "high")
        print(
            "  RPC match    : "
            f"event_id={rpc.get('event_id')} opnum={rpc.get('procnum')} "
            f"delta={rpc.get('delta_seconds')}s endpoint={rpc.get('endpoint') or '-'} "
            f"activity={rpc.get('activity_id') or '-'}"
        )
        print(f"  Attribution  : {method} confidence={confidence}")
        if rpc.get("network_address"):
            print(f"  RPC network  : {rpc['network_address']}")
    else:
        print("  RPC match    : none in correlation window")
        candidates = record.get("rpc_candidate_callers") or []
        if candidates:
            print("  RPC candidates:")
            for candidate in candidates[:8]:
                proc = candidate.get("process", {}) or {}
                print(
                    "    - "
                    f"delta={candidate.get('delta_seconds')}s "
                    f"pid={candidate.get('pid')} name={proc.get('name') or '-'} "
                    f"exe={proc.get('exe') or '-'} "
                    f"uuid={candidate.get('interface_uuid')} "
                    f"opnum={candidate.get('procnum')} "
                    f"endpoint={candidate.get('endpoint') or '-'} "
                    f"activity={candidate.get('activity_id') or '-'}"
                )
    print(flush=True)


def append_jsonl(path: str, record: dict[str, Any]) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Monitor service creation and attribute it via SCMR RPC ETW."
    )
    parser.add_argument(
        "--window",
        type=float,
        default=20.0,
        help="Seconds to correlate RPC CreateService calls with System 7045.",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=1.0,
        help="Seconds between System event log polls.",
    )
    parser.add_argument(
        "--settle-delay",
        type=float,
        default=1.5,
        help="Seconds to wait after 7045 before matching queued RPC events.",
    )
    parser.add_argument("--jsonl", help="Write full records to this JSONL file.")
    parser.add_argument(
        "--debug-rpc",
        action="store_true",
        help="Print SCMR RPC calls, including nearby caller candidates.",
    )
    parser.add_argument(
        "--debug-all-rpc",
        action="store_true",
        help="Print every parsed RPC Event ID 5. This can be noisy.",
    )
    parser.add_argument(
        "--debug-process",
        action="append",
        default=[],
        help="Only print debug RPC events from this process name. Repeatable, e.g. --debug-process sc.exe.",
    )
    parser.add_argument(
        "--debug-pid",
        action="append",
        type=int,
        default=[],
        help="Only print debug RPC events from this PID. Repeatable.",
    )
    parser.add_argument(
        "--allow-nearby-attribution",
        action="store_true",
        help="Allow nearby non-CreateService SCMR client calls to populate Caller with medium confidence.",
    )
    args = parser.parse_args()

    if sys.platform != "win32":
        print("This monitor only runs on Windows.", file=sys.stderr)
        return 2
    if win32evtlog is None:
        print("Missing pywin32. Install it with: python -m pip install pywin32", file=sys.stderr)
        return 2
    if psutil is None:
        print("Missing psutil. Install it with: python -m pip install psutil", file=sys.stderr)
        return 2
    if not is_admin():
        print(
            "[!] Not running elevated. Enabling Microsoft-Windows-RPC ETW may fail. "
            "Run from an Administrator terminal.",
            file=sys.stderr,
        )

    rpc_queue: "queue.Queue[dict[str, Any]]" = queue.Queue()
    correlator = ServiceCreateCorrelator(args.window)
    rpc_monitor = RpcEtwMonitor(
        rpc_queue,
        debug_rpc=args.debug_rpc,
        debug_all_rpc=args.debug_all_rpc,
        debug_pids=set(args.debug_pid),
        debug_process_names=set(args.debug_process),
    )
    stop_event = threading.Event()

    def handle_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, handle_stop)
    signal.signal(signal.SIGTERM, handle_stop)

    try:
        rpc_monitor.start()
    except OSError as exc:
        print(f"Failed to start RPC ETW monitor: {exc}", file=sys.stderr)
        print("Try running from an Administrator terminal.", file=sys.stderr)
        return 1

    start_ts = time.time()
    seen_7045: set[str] = set()
    pending_7045: deque[tuple[float, dict[str, Any]]] = deque()

    print(f"[{local_now()}] Watching for service creation.")
    print(
        "Attribution source: exact Microsoft-Windows-RPC SCMR CreateService "
        "when available; nearby SCMR calls are candidates by default."
    )
    print("Press Ctrl+C to stop.", flush=True)

    try:
        while not stop_event.is_set():
            drain_rpc_queue(rpc_queue, correlator, debug_rpc=args.debug_rpc)

            try:
                for event in poll_7045_events(
                    start_ts=start_ts, seen_record_ids=seen_7045
                ):
                    pending_7045.append((time.time(), event))
            except Exception as exc:
                print(f"[eventlog-error] {type(exc).__name__}: {exc}", file=sys.stderr)

            now = time.time()
            while pending_7045 and now - pending_7045[0][0] >= args.settle_delay:
                _, event = pending_7045.popleft()
                drain_rpc_queue(rpc_queue, correlator, debug_rpc=args.debug_rpc)
                record = build_service_record(
                    event,
                    correlator,
                    allow_nearby_attribution=args.allow_nearby_attribution,
                )
                print_record(record)
                if args.jsonl:
                    append_jsonl(args.jsonl, record)

            stop_event.wait(args.poll_interval)
    finally:
        rpc_monitor.stop()
        print(f"[{local_now()}] Stopped.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
