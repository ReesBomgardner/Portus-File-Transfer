# Builds the server, the command-line client and the workbench into build\ (as make does).
#   powershell -ExecutionPolicy Bypass -File tools\windows\build.ps1
. "$PSScriptRoot\common.ps1"
Build-All
Write-Host 'Built.'
