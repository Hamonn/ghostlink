# CI check of scripts/install.ps1: install, upgrade while running, uninstall.
# Run by .github/workflows/ci.yml under Windows PowerShell 5.1 and PowerShell 7.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$install = Join-Path $root 'scripts\install.ps1'
$dir = Join-Path $env:RUNNER_TEMP 'gl'
$exe = Join-Path $dir 'ghostlink.exe'
function UserPath { @([Environment]::GetEnvironmentVariable('Path', 'User') -split ';') }

Write-Host "PowerShell $($PSVersionTable.PSVersion)"

& $install -InstallDir $dir
& $exe --help | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'the installed binary does not run' }
if (-not ((UserPath) -contains $dir)) { throw 'PATH was not updated' }

# Upgrade while the old binary is running: it must be renamed aside.
$home2 = Join-Path $env:RUNNER_TEMP 'glhome'
$p = Start-Process -FilePath $exe -ArgumentList @('--home', $home2, 'daemon') -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 2
try {
    & $install -InstallDir $dir
    if (-not (Test-Path -LiteralPath "$exe.old")) { throw 'the running binary was not moved aside' }
    & $exe --help | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'the upgraded binary does not run' }
} finally {
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
}

# A file of someone else's in the install folder must survive uninstall.
$other = Join-Path $dir 'not-ghostlink.txt'
Set-Content -LiteralPath $other -Value 'keep me'
& $install -InstallDir $dir -Uninstall
if (Test-Path -LiteralPath $exe) { throw 'uninstall left ghostlink.exe' }
if (Test-Path -LiteralPath "$exe.old") { throw 'uninstall left ghostlink.exe.old' }
if (-not (Test-Path -LiteralPath $other)) { throw 'uninstall removed a file that is not GhostLink''s' }
if ((UserPath) -contains $dir) { throw 'uninstall left the PATH entry' }
Write-Host 'install script OK'
