# The test suite on Windows: what make test runs, minus the module-boundary probes (the Mac and
# Linux runs check those) and Docker. Everything it prints also goes to a transcript in build\,
# which is the evidence to send back.
#   powershell -ExecutionPolicy Bypass -File tools\windows\test.ps1
#
# Each test class prints its own results; a test that can't run here says "skip" and why.
# The script ends with the classes that failed, and exits 1 if any did.
. "$PSScriptRoot\common.ps1"

$stamp = Get-Date -Format 'yyyy-MM-dd-HHmm'
$transcript = Join-Path $Build "windows-test-$stamp.txt"
New-Item -ItemType Directory -Force -Path $Build | Out-Null
Start-Transcript -Path $transcript | Out-Null
try {
    Write-Host "Windows: $([System.Environment]::OSVersion.VersionString)"
    Build-All

    $testOut = Join-Path $Build 'test'
    if (Test-Path $testOut) { Remove-Item -Recurse -Force $testOut }
    New-Item -ItemType Directory -Force -Path $testOut | Out-Null
    $argFile = Join-Path $Build 'test-sources.txt'
    Write-ArgFile $argFile (Get-Sources (Join-Path $Root 'test'))
    $modules = Get-ModulesClassPath
    Write-Host 'javac test'
    Invoke-Checked $Javac @('--release', '21', '-encoding', 'UTF-8', '-d', ($testOut -replace '\\', '/'),
                           '-cp', "$modules;$($FlatLafJar -replace '\\', '/')", "@$argFile")

    $python = Find-Python
    $options = @($JavaOptions)
    if ($python) {
        Write-Host "Python: $python"
        $options += "-Dportus.python=$python"
    } else {
        Write-Host 'Python 3 was not found: the tests against the reference server will say skip.'
    }

    $classPath = "$($testOut -replace '\\', '/');$modules;$($FlatLafJar -replace '\\', '/')"
    $runs = @(
        @('portus.ServerStartTest'),
        @('portus.ProtocolTest'),
        @('portus.TlsTest'),
        @('portus.AuthorizationTest'),
        @('portus.DaemonTest'),
        @('portus.CliTest'),
        @('portus.ReferenceServerTest'),
        @('portus.WorkbenchEngineTest'),
        @('portus.ServerStateFuzzer', '300', '1'),
        @('portus.ClientReplyFuzzer', '30000', '1'),
        @('portus.WorkbenchTextTest'),
        @('portus.ThemeContrastTest'),
        @('portus.WindowsRulesTest'),
        @('portus.RsaAttacksTest')
    )
    $failed = @()
    Push-Location $Root
    try {
        foreach ($run in $runs) {
            Write-Host ''
            Write-Host "== $($run -join ' ')"
            try {
                Invoke-Checked $Java ($options + @('-cp', $classPath) + $run)
            } catch {
                $failed += $run[0]
            }
        }
        if ($python) {
            Write-Host ''
            Write-Host '== the reference server''s own tests (tools/reference-server/test_server.py)'
            try { Invoke-Checked $python @('tools/reference-server/test_server.py') } catch { $failed += 'test_server.py' }
        }
    } finally {
        Pop-Location
    }

    Write-Host ''
    if ($failed.Count -eq 0) {
        Write-Host 'All test classes passed (see above for any skips and their reasons).'
    } else {
        Write-Host "FAILED: $($failed -join ', ')"
    }
} finally {
    Stop-Transcript | Out-Null
    Write-Host "Transcript: $transcript"
}
if ($failed.Count -ne 0) { exit 1 }
