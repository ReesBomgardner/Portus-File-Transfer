# The desktop workbench, with its own server on this machine, as make run-workbench does.
#   powershell -ExecutionPolicy Bypass -File tools\windows\workbench.ps1
#   ... workbench.ps1 -Server 192.168.1.23:3443      (to start with another machine's server)
param([string]$Server = '')
. "$PSScriptRoot\common.ps1"
Use-Build
$classPath = "$(Get-ModulesClassPath);$($FlatLafJar -replace '\\', '/')"
$arguments = @()
if ($Server) { $arguments += "--host=$Server" }
& $Java @JavaOptions -cp $classPath portus.workbench.WorkbenchApp @arguments
exit $LASTEXITCODE
