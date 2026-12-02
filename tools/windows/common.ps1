# Shared by the scripts in this folder: finds Java, fetches and checks FlatLaf, builds the modules.
# Dot-source it: . "$PSScriptRoot\common.ps1"
# Written for Windows PowerShell 5.1 and PowerShell 7. ASCII only, so 5.1 reads it correctly.

$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Build = Join-Path $Root 'build'

# The same pinned artifact as the Makefile: HTTPS protects the download, the hash pins the jar.
$FlatLafVersion = '3.5.4'
$FlatLafJar = Join-Path $Root "lib\flatlaf-$FlatLafVersion.jar"
$FlatLafUrl = "https://repo1.maven.org/maven2/com/formdev/flatlaf/$FlatLafVersion/flatlaf-$FlatLafVersion.jar"
$FlatLafSha256 = '3c34b6aeb2f170a954c4358647eb43b68b447a2c351ff311072f7157a5d4e2fe'

# Java prints UTF-8; the console shows it as such.
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$JavaOptions = @('-Dstdout.encoding=UTF-8', '-Dstderr.encoding=UTF-8')

function Find-JdkTool([string]$Name) {
    if ($env:JAVA_HOME) {
        $candidate = Join-Path $env:JAVA_HOME "bin\$Name.exe"
        if (Test-Path $candidate) { return $candidate }
    }
    $command = Get-Command "$Name.exe" -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    throw "$Name was not found. Install JDK 21 or newer, then set JAVA_HOME to it or put its bin folder on PATH."
}

$Java = Find-JdkTool 'java'
$Javac = Find-JdkTool 'javac'
# Said with the version: a window whose JAVA_HOME or PATH points at another JDK runs that one.
$JavaFoundBy = if ($env:JAVA_HOME -and $Java.StartsWith($env:JAVA_HOME, [System.StringComparison]::OrdinalIgnoreCase)) { 'JAVA_HOME' } else { 'PATH' }

# Runs a program, shows what it prints, and stops if it fails. Native programs that write to
# standard error would otherwise stop Windows PowerShell 5.1 under ErrorActionPreference Stop.
function Invoke-Checked([string]$Exe, [string[]]$Arguments) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe @Arguments 2>&1 | ForEach-Object { "$_" } | Out-Host
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $saved
    }
    if ($code -ne 0) { throw "$([System.IO.Path]::GetFileName($Exe)) failed (exit code $code)" }
}

function Assert-JavaVersion {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $first = (& $Java -version 2>&1 | Select-Object -First 1 | ForEach-Object { "$_" }) } finally { $ErrorActionPreference = $saved }
    if ($first -notmatch 'version "(\d+)') { throw "Could not read the Java version from: $first" }
    $major = [int]$Matches[1]
    if ($major -lt 21) { throw "Java $major is at $Java (found through $JavaFoundBy); 21 or newer is needed (set JAVA_HOME)." }
    Write-Host "Java $major at $Java (found through $JavaFoundBy)"
    if ($major -ne 21) {
        Write-Warning "Portus targets Java 21, and a firewall rule for Java 21's java.exe does not cover this one. Set JAVA_HOME to a JDK 21 unless you meant this."
    }
}

function Get-FlatLaf {
    if (-not (Test-Path $FlatLafJar)) {
        New-Item -ItemType Directory -Force -Path (Split-Path $FlatLafJar) | Out-Null
        $download = "$FlatLafJar.download"
        Write-Host "Downloading FlatLaf $FlatLafVersion"
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $FlatLafUrl -OutFile $download -UseBasicParsing
        $got = (Get-FileHash -Algorithm SHA256 $download).Hash.ToLowerInvariant()
        if ($got -ne $FlatLafSha256) {
            Remove-Item $download
            throw "FlatLaf checksum mismatch: $FlatLafUrl is not the pinned artifact"
        }
        Move-Item $download $FlatLafJar
    }
    $got = (Get-FileHash -Algorithm SHA256 $FlatLafJar).Hash.ToLowerInvariant()
    if ($got -ne $FlatLafSha256) { throw "FlatLaf checksum mismatch: $FlatLafJar is not the pinned artifact; delete it and run again" }
}

# Paths for javac argument files: forward slashes, so no backslash is read as an escape, and quoted.
function Write-ArgFile([string]$File, [string[]]$Paths) {
    $lines = $Paths | ForEach-Object { '"' + ($_ -replace '\\', '/') + '"' }
    [System.IO.File]::WriteAllLines($File, [string[]]$lines)
}

function Get-Sources([string]$Folder) {
    return @(Get-ChildItem -Path $Folder -Recurse -Filter '*.java' | ForEach-Object { $_.FullName })
}

function Join-ClassPath([string[]]$Parts) {
    return ($Parts | ForEach-Object { $_ -replace '\\', '/' }) -join ';'
}

# The modules, each compiled with only what it may depend on (the Makefile's table).
function Build-All {
    Assert-JavaVersion
    Get-FlatLaf
    $nothing = Join-Path $Build '.nothing'
    New-Item -ItemType Directory -Force -Path $nothing | Out-Null
    $modules = @(
        @{ Name = 'protocol';  ClassPath = @($nothing);                                                              Limit = $true },
        @{ Name = 'server';    ClassPath = @((Join-Path $Build 'protocol'));                                         Limit = $true },
        @{ Name = 'cli';       ClassPath = @((Join-Path $Build 'protocol'));                                         Limit = $true },
        @{ Name = 'workbench'; ClassPath = @((Join-Path $Build 'protocol'), (Join-Path $Build 'server'), $FlatLafJar); Limit = $false }
    )
    foreach ($module in $modules) {
        $out = Join-Path $Build $module.Name
        if (Test-Path $out) { Remove-Item -Recurse -Force $out }
        New-Item -ItemType Directory -Force -Path $out | Out-Null
        $argFile = Join-Path $Build "$($module.Name)-sources.txt"
        Write-ArgFile $argFile (Get-Sources (Join-Path $Root "$($module.Name)\src"))
        $arguments = @('--release', '21', '-encoding', 'UTF-8')
        if ($module.Limit) { $arguments += @('--limit-modules', 'java.base') }
        $arguments += @('-sourcepath', ((Join-Path $Root "$($module.Name)\src") -replace '\\', '/'),
                        '-cp', (Join-ClassPath $module.ClassPath), '-d', ($out -replace '\\', '/'), "@$argFile")
        Write-Host "javac $($module.Name)"
        Invoke-Checked $Javac $arguments
    }
    Set-Content -Path (Join-Path $Build '.built') -Value (Get-Date -Format o)
}

# What the run scripts call: build only when there is no build or a source file is newer than it,
# as make does. Build-All deletes the module folders first, so running it while a server or the
# workbench started from this folder is running would replace their classes under them.
function Use-Build {
    $stamp = Join-Path $Build '.built'
    $stale = -not (Test-Path $stamp)
    if (-not $stale) {
        foreach ($name in @('protocol', 'server', 'cli', 'workbench')) {
            if (-not (Test-Path (Join-Path $Build $name))) { $stale = $true; break }
        }
    }
    if (-not $stale) {
        $built = (Get-Item $stamp).LastWriteTimeUtc
        foreach ($name in @('protocol', 'server', 'cli', 'workbench')) {
            $newer = Get-ChildItem -Path (Join-Path $Root "$name\src") -Recurse -Filter '*.java' |
                Where-Object { $_.LastWriteTimeUtc -gt $built } | Select-Object -First 1
            if ($newer) { $stale = $true; break }
        }
    }
    if ($stale) { Build-All } else { Assert-JavaVersion; Get-FlatLaf }
}

function Get-ModulesClassPath {
    return Join-ClassPath @((Join-Path $Build 'protocol'), (Join-Path $Build 'server'), (Join-Path $Build 'cli'), (Join-Path $Build 'workbench'))
}

# The Python the reference server runs under: "python" if it is Python 3, else "python3", else none.
# The Microsoft Store's "python" placeholder prints nothing and fails, so it counts as none.
function Find-Python {
    foreach ($name in @('python', 'python3')) {
        $command = Get-Command "$name.exe" -ErrorAction SilentlyContinue
        if (-not $command) { continue }
        $saved = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { $version = (& $command.Source --version 2>&1 | ForEach-Object { "$_" }) -join ' ' } finally { $ErrorActionPreference = $saved }
        if ($LASTEXITCODE -eq 0 -and $version -match '^Python 3') { return $command.Source }
    }
    return $null
}
