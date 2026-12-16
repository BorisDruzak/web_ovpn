# Run in the Windows session that owns the ui-vpn-deploy SSH profile.
$ErrorActionPreference = 'Stop'
$name = 'Network Observer Alerts'
$destination = Join-Path $env:LOCALAPPDATA 'NetworkAlerts'
$python = (Get-Command pythonw.exe).Source
$listener = Join-Path $destination 'desktop.py'
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$existing = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
if ($existing -and $existing.Actions.Arguments -ne ('-IB "{0}"' -f $listener)) {
    throw 'Task name already in use'
}
if ($existing) { Stop-ScheduledTask -InputObject $existing }
New-Item -ItemType Directory -Path $destination -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\netctl\alerts\desktop.py') -Destination $listener
$action = New-ScheduledTaskAction -Execute $python -Argument ('-IB "{0}"' -f $listener) -WorkingDirectory $destination
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 30 `
    -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings `
    -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $name
