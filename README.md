# rpc-service-create-monitor

Windows service creation monitor that combines:

- Service Control Manager event log `7045`
- `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>` registry state
- `Microsoft-Windows-RPC` ETW evidence around SCMR/SVCCTL calls

The goal is to answer: when a service is created, what service was created,
what registry key and executable path were written, and what RPC/process
evidence exists near the creation.

## Current Reality Check

This project is intentionally honest about a sharp edge:

- Registry writes usually show `services.exe`, not the original caller.
- RPC ETW can expose strong evidence for SCMR/SVCCTL activity.
- On some Windows builds, local `sc.exe create` does **not** expose a clean
  `RCreateServiceW` / `RCreateServiceWOW64W` client event through
  `Microsoft-Windows-RPC`.
- In those cases, the tool reports nearby SCMR calls as candidates instead of
  pretending they are exact callers.

For high-confidence local attribution, combine this tool with Security `4688`
process creation, Security `4697` service install auditing, Sysmon, EDR telemetry,
or API-level instrumentation.

## Install

Use an elevated Windows terminal.

```powershell
git clone https://github.com/your-org/rpc-service-create-monitor.git
cd rpc-service-create-monitor
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
python -m pip install -e .
```

## Run

Minimal:

```powershell
rpc-service-monitor
```

Debug only SCMR calls from `sc.exe`:

```powershell
rpc-service-monitor --debug-rpc --debug-process sc.exe --window 120 --settle-delay 5
```

Write structured JSONL:

```powershell
rpc-service-monitor --jsonl service_creates.jsonl
```

Medium-confidence nearby attribution is disabled by default. Enable it only if
you explicitly want nearby non-CreateService SCMR calls to populate `Caller`:

```powershell
rpc-service-monitor --allow-nearby-attribution
```

## Validate

Open two elevated PowerShell windows.

Window 1:

```powershell
rpc-service-monitor --debug-rpc --debug-process sc.exe --window 120 --settle-delay 5
```

Window 2:

```powershell
$svc = "CodexRpcMonTest_$PID"
sc.exe create $svc binPath= "$env:SystemRoot\System32\cmd.exe /c exit 0" start= demand DisplayName= "Codex RPC Monitor Test"
Start-Sleep -Seconds 5
sc.exe delete $svc
```

Expected service fields:

- service name
- registry path
- `ImagePath`
- resolved file path
- account
- exact RPC match if available
- nearby RPC candidates otherwise

## Output Example

```text
[2026-06-14T12:31:48+08:00] Service created
  Service name : Codex RPC Monitor Test
  Registry     : HKLM\SYSTEM\CurrentControlSet\Services\Codex RPC Monitor Test
  ImagePath    : C:\WINDOWS\System32\cmd.exe /c exit 0
  File path    : C:\WINDOWS\System32\cmd.exe
  Account      : LocalSystem
  Caller       : -
  RPC match    : none in correlation window
  RPC candidates:
    - delta=4.337s pid=17020 name=powershell.exe exe=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe uuid=367abb81-9844-35f1-ad32-98f038001003 opnum=0 endpoint=ntsvcs
```

## Documentation

- [Architecture](docs/architecture.md)
- [Validation Guide](docs/validation.md)
- [Limitations](docs/limitations.md)

## Safety

The monitor is read-only, but validation examples create and delete a temporary
test service. Run only in a lab or on systems where you are authorized to test.
