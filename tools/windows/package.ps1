# Packages the project for Windows into build\package\ (as make package does on macOS and Linux):
#   Portus-<version>[-<label>]-windows-x64.zip, holding
#     Portus\   the workbench app (Portus.exe), with its own Java
#     tools\               portus.cmd, portus-server.cmd, portus-keygen.cmd, with a smaller Java of their own
# No installer: unzip anywhere and run (an .msi would need the WiX Toolset).
# Each Java runtime is checked by running PackageSmoke with it before anything is packaged.
#   powershell -ExecutionPolicy Bypass -File tools\windows\package.ps1
# Builds before a release carry its version with a label in the file name, as on macOS (which refuses
# an app version starting with 0); the release is built with -Label ''.
param([string]$Version = '1.0.1', [string]$Label = 'preview')
. "$PSScriptRoot\common.ps1"

$Jar = Find-JdkTool 'jar'
$Jdeps = Find-JdkTool 'jdeps'
$Jlink = Find-JdkTool 'jlink'
$Jpackage = Find-JdkTool 'jpackage'
$Name = 'Portus'
$Suffix = ''
if ($Label) { $Suffix = "-$Label" }
$Out = Join-Path $Build 'package'

Build-All
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
$jars = Join-Path $Out 'jars'
$wbJars = Join-Path $jars 'workbench'
$toolJars = Join-Path $jars 'tools'
$check = Join-Path $Out 'check'
$icons = Join-Path $Out 'icons'
foreach ($d in @($wbJars, $toolJars, $check, $icons)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }

Write-Host '== jars'
foreach ($m in @('protocol', 'server', 'cli', 'workbench')) {
    Invoke-Checked $Jar @('--create', '--file', (Join-Path $jars "$m.jar"), '-C', (Join-Path $Build $m), '.')
}
foreach ($m in @('protocol', 'server', 'workbench')) { Copy-Item (Join-Path $jars "$m.jar") $wbJars }
Copy-Item $FlatLafJar $wbJars
foreach ($m in @('protocol', 'server', 'cli')) { Copy-Item (Join-Path $jars "$m.jar") $toolJars }

Write-Host '== modules (jdeps)'
# jdk.crypto.ec is loaded as a provider, which jdeps can't see; added where the JDK still has it.
$saved = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
try { $listed = (& $Java --list-modules 2>&1 | ForEach-Object { "$_" }) } finally { $ErrorActionPreference = $saved }
$ec = ''
if ($listed | Where-Object { $_ -like 'jdk.crypto.ec@*' }) { $ec = ',jdk.crypto.ec' }
function Get-Modules([string]$Folder) {
    $inputs = @(Get-ChildItem -Path $Folder -Filter '*.jar' | ForEach-Object { $_.FullName })
    $saved = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $result = (& $Jdeps --ignore-missing-deps --multi-release 21 --print-module-deps @inputs 2>&1 | ForEach-Object { "$_" }) }
    finally { $ErrorActionPreference = $saved }
    if ($LASTEXITCODE -ne 0) { throw "jdeps failed: $result" }
    return (($result | Select-Object -Last 1).Trim() + $ec)
}
$wbModules = Get-Modules $wbJars
$toolModules = Get-Modules $toolJars
Write-Host "workbench: $wbModules"
Write-Host "tools:     $toolModules"

Write-Host '== runtimes (jlink)'
$wbRuntime = Join-Path $Out 'runtime-workbench'
$toolRuntime = Join-Path $Out 'runtime-tools'
foreach ($pair in @(@($wbModules, $wbRuntime), @($toolModules, $toolRuntime))) {
    Invoke-Checked $Jlink @('--add-modules', $pair[0], '--strip-debug', '--no-man-pages', '--no-header-files',
                           '--compress=zip-6', '--output', $pair[1])
}

Write-Host '== checking each runtime (PackageSmoke)'
$sources = @('PackageSmoke', 'TestKeys', 'IconExport') | ForEach-Object { Join-Path $Root "test\portus\$_.java" }
Invoke-Checked $Javac (@('--release', '21', '-encoding', 'UTF-8', '-d', ($check -replace '\\', '/'),
                         '-cp', "$(Get-ModulesClassPath);$($FlatLafJar -replace '\\', '/')") + $sources)
$toolCp = Join-ClassPath (@($check) + @('protocol', 'server', 'cli' | ForEach-Object { Join-Path $toolJars "$_.jar" }))
Invoke-Checked (Join-Path $toolRuntime 'bin\java.exe') ($JavaOptions + @('-cp', $toolCp, 'portus.PackageSmoke', 'tools'))
$wbCp = Join-ClassPath (@($check) + @(Get-ChildItem -Path $wbJars -Filter '*.jar' | ForEach-Object { $_.FullName }))
Invoke-Checked (Join-Path $wbRuntime 'bin\java.exe') ($JavaOptions + @('-cp', $wbCp, 'portus.PackageSmoke', 'workbench'))

Write-Host '== icons'
Invoke-Checked $Java @('-Djava.awt.headless=true', '-cp', "$(Join-ClassPath @($check));$(Get-ModulesClassPath);$($FlatLafJar -replace '\\', '/')",
                       'portus.IconExport', $icons)

Write-Host '== the workbench app (jpackage)'
$stage = Join-Path $Out "Portus-$Version$Suffix-windows-x64"
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Invoke-Checked $Jpackage @('--type', 'app-image', '--name', $Name, '--app-version', $Version,
    '--input', $wbJars, '--main-jar', 'workbench.jar', '--main-class', 'portus.workbench.WorkbenchApp',
    '--runtime-image', $wbRuntime, '--icon', (Join-Path $icons 'app.ico'), '--dest', $stage)
# The app makes keys (Settings, sharing and This Device's Key) with its runtime's own keytool.
if (-not (Get-ChildItem -Path $stage -Recurse -Filter 'keytool.exe' -ErrorAction SilentlyContinue | Select-Object -First 1)) {
    throw "the app's runtime has no bin\keytool.exe: the app could not make keys"
}

Write-Host '== the command-line tools'
$tools = Join-Path $stage 'tools'
foreach ($d in @('bin', 'lib')) { New-Item -ItemType Directory -Force -Path (Join-Path $tools $d) | Out-Null }
Copy-Item -Recurse $toolRuntime (Join-Path $tools 'runtime')
Get-ChildItem -Path $toolJars -Filter '*.jar' | Copy-Item -Destination (Join-Path $tools 'lib')
# The licenses travel with the package (MIT for Portus; FlatLaf's Apache-2.0 requires its text).
Copy-Item (Join-Path $Root 'LICENSE'), (Join-Path $Root 'THIRD-PARTY-NOTICES.txt') -Destination $stage
function Write-Launcher([string]$File, [string]$Jars, [string]$Main) {
    $text = @(
        '@echo off',
        "rem $File runs $Main with the Java runtime in this folder.",
        'setlocal',
        'set "HERE=%~dp0.."',
        "`"%HERE%\runtime\bin\java.exe`" -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8 -cp `"$Jars`" $Main %*",
        'exit /b %ERRORLEVEL%'
    )
    [System.IO.File]::WriteAllLines((Join-Path $tools "bin\$File"), [string[]]$text)
}
Write-Launcher 'portus.cmd' '%HERE%\lib\protocol.jar;%HERE%\lib\cli.jar' 'portus.cli.Cli'
Write-Launcher 'portus-server.cmd' '%HERE%\lib\protocol.jar;%HERE%\lib\server.jar' 'portus.server.Server'
Write-Launcher 'portus-keygen.cmd' '%HERE%\lib\protocol.jar' 'portus.protocol.tls.Keygen'
Write-Launcher 'portus-audit.cmd' '%HERE%\lib\protocol.jar;%HERE%\lib\server.jar' 'portus.server.AuditLog'
[System.IO.File]::WriteAllLines((Join-Path $tools 'README.txt'), [string[]]@(
    "Portus $Version$Suffix, command-line tools for Windows (x64). No Java needs to be installed.",
    '',
    '  bin\portus-keygen.cmd FILE [NAME]                 create a key (asks for a passphrase, prints its fingerprint)',
    '  bin\portus-server.cmd --config=portus.conf        run the server; add --check-config or --health',
    '  bin\portus.cmd --key=me.p12 HOST PORT [COMMAND]   the client: shares, ls, get, put, rm, mv, jobs, wait, quit',
    '  bin\portus-audit.cmd verify audit.log [--anchors=anchors.txt]  check the server''s audit log',
    '',
    'tools\windows\README.md in the project explains the configuration file and starting the server at sign-in.'))

$zip = Join-Path $Out "Portus-$Version$Suffix-windows-x64.zip"
Compress-Archive -Path $stage -DestinationPath $zip
Write-Host ''
Write-Host "Package: $zip"
