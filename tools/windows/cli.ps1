# The command-line client, as make connect does. With commands after the port it runs them and
# exits; without, it reads commands (shares, ls, get, put, rm, mv, jobs, wait, quit).
#   powershell -ExecutionPolicy Bypass -File tools\windows\cli.ps1 -Key C:\Users\me\me.p12 -Server 192.168.1.23 -Port 3443 ls my-files
param(
    [Parameter(Mandatory = $true)][string]$Key,
    [string]$Server = '127.0.0.1',
    [int]$Port = 3443,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest = @()
)
. "$PSScriptRoot\common.ps1"
Use-Build
$classPath = Join-ClassPath @((Join-Path $Build 'protocol'), (Join-Path $Build 'cli'))
& $Java @JavaOptions -cp $classPath portus.cli.Cli "--key=$Key" $Server $Port @Rest
exit $LASTEXITCODE
