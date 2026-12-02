# Creates a key (asks for a passphrase, prints the fingerprint), as make keygen does. The key file
# is made readable by you alone.
#   powershell -ExecutionPolicy Bypass -File tools\windows\keygen.ps1 -File C:\Portus\server.p12 -Name server
param(
    [Parameter(Mandatory = $true)][string]$File,
    [string]$Name = ''
)
. "$PSScriptRoot\common.ps1"
Use-Build
$arguments = @($File)
if ($Name) { $arguments += $Name }
& $Java @JavaOptions -cp (Join-ClassPath @((Join-Path $Build 'protocol'))) portus.protocol.tls.Keygen @arguments
exit $LASTEXITCODE
