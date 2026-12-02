# Times Portus, scp and rsync moving the same files between this PC and a Mac on the same
# network: one large file (big.bin) and a folder of small files (many/), each way, at whatever
# sizes they are on the Mac. The Mac serves all three
# (portus-server, Remote Login, Homebrew's rsync); this PC is the client. rsync runs in WSL,
# timed inside it, so starting WSL isn't counted. Portus and scp are timed from the outside,
# their start and handshake included.
#
# Each test runs once to warm the caches, then -Runs times. Every run is checked (file count and
# bytes) before its time counts. Times go to C:\bench\times-<date>.tsv, and a summary of medians
# is printed at the end.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\bench.ps1 -Mac 192.168.4.57 -User rees `
#     -Portus 'C:\Users\rees\Portus\tools\bin\portus.cmd'
param(
    [Parameter(Mandatory)] [string] $Mac,
    [Parameter(Mandatory)] [string] $User,
    [Parameter(Mandatory)] [string] $Portus,
    [string] $Key = "$HOME\portus-bench\win.p12",
    [string] $Passphrase = "$HOME\portus-bench\win.pass",
    [string] $RsyncPath = '/opt/homebrew/bin/rsync',
    [int] $Runs = 3
)
$ErrorActionPreference = 'Stop'
$work = 'C:\bench'
$remote = 'portus-bench/files'   # on the Mac, under your home folder; the share named files
$target = "$User@$Mac"
$log = Join-Path $work ('times-{0:yyyy-MM-dd-HHmm}.tsv' -f (Get-Date))
New-Item -ItemType Directory -Force -Path "$work\portus", "$work\scp" | Out-Null

function Native([string] $what, $output) {
    if ($LASTEXITCODE -ne 0) {
        $output | Select-Object -Last 5 | ForEach-Object { Write-Host "  $_" }
        throw "$what failed (exit $LASTEXITCODE)"
    }
}
function OnMac([string] $command) {
    $out = ssh -o BatchMode=yes $target $command
    Native "ssh $command"
    return $out
}
function InWsl([string] $command) {
    $out = wsl -e bash -c $command
    Native "wsl $command"
    return $out
}
# Portus with its key; the server's key must already be trusted (see the instructions).
function PortusArgs([int] $connections) {
    return @("--key=$Key", "--passphrase-file=$Passphrase", "--connections=$connections", $Mac, '3443')
}
$bigBytes = [long](OnMac "stat -f %z ~/$remote/big.bin")
$names = @(OnMac "ls ~/$remote/many")
$manyBytes = [long](OnMac "cat ~/$remote/many/* | wc -c")
Write-Host ('big.bin: {0:N0} bytes; many: {1} files, {2:N0} bytes' -f $bigBytes, $names.Count, $manyBytes)

# What each test does: Prepare (not timed), Run (timed, or returns rsync's own time), Check.
$tests = [ordered]@{}
$tests['portus  download big'] = @{
    Bytes = $bigBytes
    Prepare = { Remove-Item -Force -ErrorAction Ignore "$work\portus\big.bin", "$work\portus\.big.bin.portus-part*" }
    Run = { Set-Location "$work\portus"; $o = & $Portus @(PortusArgs 4) get files big.bin big.bin --no-resume; Native 'portus get' $o }
    Check = { (Get-Item "$work\portus\big.bin").Length -eq $bigBytes }
}
foreach ($c in 1, 4) {
    $tests["portus  download many ($c conn)"] = @{
        Bytes = $manyBytes; Connections = $c
        Prepare = { Remove-Item -Recurse -Force -ErrorAction Ignore "$work\portus\many"; New-Item -ItemType Directory -Force "$work\portus\many" | Out-Null }
        Run = { param($t) Set-Location "$work\portus\many"; $o = ($names | ForEach-Object { "get files many/$_ $_ --no-resume" }) | & $Portus @(PortusArgs $t.Connections); Native 'portus get many' $o }
        Check = { ((Get-ChildItem "$work\portus\many" -File | Measure-Object Length -Sum).Sum) -eq $manyBytes }
    }
}
$tests['scp     download big'] = @{
    Bytes = $bigBytes
    Prepare = { Remove-Item -Force -ErrorAction Ignore "$work\scp\big.bin" }
    Run = { scp -q -o BatchMode=yes "${target}:$remote/big.bin" "$work\scp\big.bin"; Native 'scp' }
    Check = { (Get-Item "$work\scp\big.bin").Length -eq $bigBytes }
}
$tests['scp     download many'] = @{
    Bytes = $manyBytes
    Prepare = { Remove-Item -Recurse -Force -ErrorAction Ignore "$work\scp\many" }
    Run = { scp -q -r -o BatchMode=yes "${target}:$remote/many" "$work\scp\"; Native 'scp -r' }
    Check = { ((Get-ChildItem "$work\scp\many" -File | Measure-Object Length -Sum).Sum) -eq $manyBytes }
}
$tests['rsync   download big'] = @{
    Bytes = $bigBytes; Inside = $true
    Prepare = { InWsl 'mkdir -p ~/bench && rm -f ~/bench/big.bin' | Out-Null }
    Run = { InWsl "TIMEFORMAT=%R; { time rsync -a --rsync-path=$RsyncPath ${target}:$remote/big.bin ~/bench/; } 2>&1" }
    Check = { [long](InWsl 'stat -c %s ~/bench/big.bin') -eq $bigBytes }
}
$tests['rsync   download many'] = @{
    Bytes = $manyBytes; Inside = $true
    Prepare = { InWsl 'rm -rf ~/bench/many' | Out-Null }
    Run = { InWsl "TIMEFORMAT=%R; { time rsync -a --rsync-path=$RsyncPath ${target}:$remote/many ~/bench/; } 2>&1" }
    Check = { [long](InWsl 'du -sb ~/bench/many/*.bin | awk ''{s+=$1} END {print s}''') -eq $manyBytes }
}
# Uploads send what the downloads brought, into up-<tool> folders that are emptied before each run.
$ups = "~/$remote/up-portus ~/$remote/up-scp ~/$remote/up-rsync"
$clean = { OnMac "rm -rf $ups; mkdir -p $ups" | Out-Null }
$upBytes = { param($tool) [long](OnMac "find ~/$remote/up-$tool -type f -name '*.bin' -exec stat -f %z {} + | awk '{s+=`$1} END {print s+0}'") }
$tests['portus  upload big'] = @{
    Bytes = $bigBytes; Prepare = $clean
    Run = { Set-Location "$work\portus"; $o = & $Portus @(PortusArgs 4) put files big.bin up-portus/big.bin --no-resume; Native 'portus put' $o }
    Check = { (& $upBytes 'portus') -eq $bigBytes }
}
foreach ($c in 1, 4) {
    $tests["portus  upload many ($c conn)"] = @{
        Bytes = $manyBytes; Connections = $c; Prepare = $clean
        Run = { param($t) Set-Location "$work\portus\many"; $o = ($names | ForEach-Object { "put files $_ up-portus/$_ --no-resume" }) | & $Portus @(PortusArgs $t.Connections); Native 'portus put many' $o }
        Check = { (& $upBytes 'portus') -eq $manyBytes }
    }
}
$tests['scp     upload big'] = @{
    Bytes = $bigBytes; Prepare = $clean
    Run = { scp -q -o BatchMode=yes "$work\scp\big.bin" "${target}:$remote/up-scp/"; Native 'scp' }
    Check = { (& $upBytes 'scp') -eq $bigBytes }
}
$tests['scp     upload many'] = @{
    Bytes = $manyBytes; Prepare = $clean
    Run = { scp -q -r -o BatchMode=yes "$work\scp\many" "${target}:$remote/up-scp/"; Native 'scp -r' }
    Check = { (& $upBytes 'scp') -eq $manyBytes }
}
$tests['rsync   upload big'] = @{
    Bytes = $bigBytes; Inside = $true; Prepare = $clean
    Run = { InWsl "TIMEFORMAT=%R; { time rsync -a --rsync-path=$RsyncPath ~/bench/big.bin ${target}:$remote/up-rsync/; } 2>&1" }
    Check = { (& $upBytes 'rsync') -eq $bigBytes }
}
$tests['rsync   upload many'] = @{
    Bytes = $manyBytes; Inside = $true; Prepare = $clean
    Run = { InWsl "TIMEFORMAT=%R; { time rsync -a --rsync-path=$RsyncPath ~/bench/many ${target}:$remote/up-rsync/; } 2>&1" }
    Check = { (& $upBytes 'rsync') -eq $manyBytes }
}

# What was measured with what.
$about = @(
    "date`t$(Get-Date -Format s)",
    "windows`t$((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)",
    "adapters`t$((Get-NetAdapter | Where-Object Status -eq Up | ForEach-Object { "$($_.Name) $($_.LinkSpeed)" }) -join '; ')",
    "ssh`t$((cmd /c 'ssh -V 2>&1') -join ' ')",
    "rsync (WSL)`t$((InWsl 'rsync --version | head -1') -join ' ')",
    "rsync (Mac)`t$((OnMac "$RsyncPath --version | head -1") -join ' ')",
    "mac`t$((OnMac 'sw_vers -productVersion; sysctl -n machdep.cpu.brand_string') -join ' ')",
    "portus`t$Portus"
)
# Portus must already trust the Mac's server key, from its pairing code.
$o = & $Portus @(PortusArgs 1) shares
if ($LASTEXITCODE -ne 0) {
    $o | ForEach-Object { Write-Host "  $_" }
    throw 'Portus could not list the shares: trust the server first with its pairing code (portus://...)'
}
$about | Set-Content $log
"test`trun`tseconds" | Add-Content $log
$about | ForEach-Object { Write-Host $_ }

$times = @{}
foreach ($run in 0..$Runs) {
    foreach ($name in $tests.Keys) {
        $t = $tests[$name]
        $label = if ($run -eq 0) { 'warm-up' } else { $run }
        Write-Host ('{0,-32} {1,-8} started {2:HH:mm:ss}' -f $name, $label, (Get-Date))
        Set-Location $work   # Windows won't delete the folder a process is in
        & $t.Prepare
        if ($t.Inside) {
            $seconds = [double]((& $t.Run $t) | Select-Object -Last 1)
        } else {
            $seconds = (Measure-Command { & $t.Run $t }).TotalSeconds
        }
        if (-not (& $t.Check)) { throw "$name, run ${run}: the files that arrived are not all there" }
        "$name`t$label`t$('{0:N2}' -f $seconds)" | Add-Content $log
        Write-Host ('{0,-32} {1,-8} {2,8:N2} s' -f $name, $label, $seconds)
        if ($run -gt 0) { $times[$name] += @($seconds) }
    }
}
Set-Location $work

Write-Host "`nMedian of $Runs runs (MB = 1,000,000 bytes):"
foreach ($name in $tests.Keys) {
    $sorted = $times[$name] | Sort-Object
    $median = $sorted[[int][math]::Floor(($sorted.Count - 1) / 2)]
    if ($sorted.Count % 2 -eq 0) { $median = ($sorted[$sorted.Count / 2 - 1] + $sorted[$sorted.Count / 2]) / 2 }
    $line = '{0,-32} {1,8:N2} s {2,8:N1} MB/s' -f $name, $median, ($tests[$name].Bytes / $median / 1e6)
    Write-Host $line
    "median`t$name`t$('{0:N2}' -f $median)" | Add-Content $log
}
Write-Host "`nAll times: $log"
