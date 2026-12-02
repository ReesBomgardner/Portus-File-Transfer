# Runs the server (the daemon), as make run-server / check-config / health do.
#   powershell -ExecutionPolicy Bypass -File tools\windows\server.ps1 -Config C:\Portus\portus.conf
#   ... -Config C:\Portus\portus.conf -CheckConfig     check the file and everything it names; serve nothing
#   ... -Config C:\Portus\portus.conf -Health          is that server answering, with its own key?
# It builds only if there is no build or a source is newer (as make does); -NoBuild never builds
# (what the logon task uses: start-at-logon.ps1).
param(
    [string]$Config = 'portus.conf',
    [switch]$CheckConfig,
    [switch]$Health,
    [switch]$NoBuild,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest = @()
)
. "$PSScriptRoot\common.ps1"
if ($NoBuild) { Assert-JavaVersion } else { Use-Build }
$config = (Resolve-Path $Config).Path
$classPath = Join-ClassPath @((Join-Path $Build 'protocol'), (Join-Path $Build 'server'))
if ($CheckConfig) { $Rest = @('--check-config') + $Rest }
if ($Health) { $Rest = @('--health') + $Rest }
& $Java @JavaOptions -cp $classPath portus.server.Server "--config=$config" @Rest
exit $LASTEXITCODE
