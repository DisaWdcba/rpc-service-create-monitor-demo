$svc = "CodexRpcMonTest_$PID"

sc.exe create $svc binPath= "$env:SystemRoot\System32\cmd.exe /c exit 0" start= demand DisplayName= "Codex RPC Monitor Test"

Start-Sleep -Seconds 5

sc.exe delete $svc
