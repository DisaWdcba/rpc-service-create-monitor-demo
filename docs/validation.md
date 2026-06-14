# Validation Guide

Run all commands from elevated PowerShell.

## Basic Test

Terminal 1:

```powershell
rpc-service-monitor --debug-rpc --debug-process sc.exe --window 120 --settle-delay 5
```

Terminal 2:

```powershell
$svc = "CodexRpcMonTest_$PID"
sc.exe create $svc binPath= "$env:SystemRoot\System32\cmd.exe /c exit 0" start= demand DisplayName= "Codex RPC Monitor Test"
Start-Sleep -Seconds 5
sc.exe delete $svc
```

## JSONL Test

```powershell
rpc-service-monitor --jsonl service_creates.jsonl
Get-Content .\service_creates.jsonl -Tail 1
```

## Focus Debug Logs

Only print RPC debug output for `sc.exe`:

```powershell
rpc-service-monitor --debug-rpc --debug-process sc.exe
```

Only print RPC debug output for one PID:

```powershell
rpc-service-monitor --debug-rpc --debug-pid 1234
```

Very noisy full RPC debug, filtered to PowerShell:

```powershell
rpc-service-monitor --debug-all-rpc --debug-process powershell.exe
```

## Interpreting Results

`Caller` is high-confidence only when an exact CreateService RPC match is found.

If `Caller` is empty but `RPC candidates` are present, the monitor saw SCMR
activity near the service creation but did not see a clean CreateService client
event.
