# Architecture

## Data Sources

### System Event Log 7045

Service Control Manager event `7045` is the primary creation signal. It provides
service metadata such as service name, service type, account, and image path.

### Registry

After `7045`, the monitor reads:

```text
HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>
```

It extracts values such as `ImagePath`, `DisplayName`, `ObjectName`, `Type`,
`Start`, `ErrorControl`, and selected `Parameters` values including `ServiceDll`.

### RPC ETW

The monitor enables the `Microsoft-Windows-RPC` ETW provider and parses events
with `tdh.dll`.

Primary fields:

- `InterfaceUuid`
- `ProcNum`
- `Endpoint`
- `NetworkAddress`
- event header PID/TID
- event header ActivityId

Important SCMR/SVCCTL values:

- SCMR UUID: `367abb81-9844-35f1-ad32-98f038001003`
- `RCreateServiceW`: opnum `12`
- `RCreateServiceWOW64W`: opnum `45`

## Correlation Model

The monitor keeps short rolling buffers of:

- exact CreateService RPC client calls
- nearby SCMR client calls
- SCMR server-side observations

When `7045` appears, the monitor first tries exact CreateService RPC attribution.
If unavailable, it can list nearby SCMR candidates. By default, nearby candidates
are not promoted to exact caller attribution.

## Why Registry Alone Is Insufficient

The registry write is usually performed by `services.exe`. That is the SCM
server process, not necessarily the original process that requested service
creation. Attribution must happen at or before the SCM boundary.
