# Starts the server each time you sign in to Windows, with Task Scheduler (no extra software, no
# administrator rights: the task is yours and runs as you). Its output, alerts included, is appended
# to server.log next to the configuration file.
#   powershell -ExecutionPolicy Bypass -File tools\windows\start-at-logon.ps1 -Config C:\Portus\portus.conf
#   ... start-at-logon.ps1 -Remove          (to take the task away)
# Build first (build.ps1): the task runs what is already built and does not build at sign-in.
param(
    [string]$Config = '',
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$TaskName = 'Portus server'

if ($Remove) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed the task '$TaskName'."
    }
    exit 0
}
if (-not $Config) { throw 'Give the configuration file: -Config C:\path\to\portus.conf' }
$config = (Resolve-Path $Config).Path
$log = Join-Path (Split-Path $config) 'server.log'
$server = Join-Path $PSScriptRoot 'server.ps1'
$command = "& '$server' -Config '$config' -NoBuild *>> '$log'"
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command `"$command`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
# No time limit: a server is meant to keep running. Started again if it stops with an error.
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -Description 'Serves Portus over TLS 1.3 as the configuration file says.' -Force | Out-Null
Write-Host "Registered '$TaskName': it starts the server at sign-in and appends its output to $log"
Write-Host "Start it now without signing out: Start-ScheduledTask -TaskName '$TaskName'"
