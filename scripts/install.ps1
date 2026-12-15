# Installs (or removes) GhostLink on Windows 10 (1803+) and Windows 11.
#
#   irm https://raw.githubusercontent.com/Hamonn/ghostlink/main/scripts/install.ps1 | iex
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/Hamonn/ghostlink/main/scripts/install.ps1))) -Startup
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 [options]   # from a checkout
#
# Options:
#   -InstallDir DIR   install ghostlink.exe into DIR (default: %LOCALAPPDATA%\Programs\ghostlink)
#   -Version vX.Y.Z   install that release instead of the latest
#   -Source           build from source even if a release exists (needs go, git)
#   -Startup          also start the daemon at logon (Scheduled Task, hidden, not elevated)
#   -Uninstall        remove the program, the task and the PATH entry (keeps keys, chats, files)
#
# A release binary is checked against the release's SHA-256 checksums before
# it is installed. Without a release, GhostLink is built from source.
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\ghostlink'),
    [string]$Version = '',
    [switch]$Source,
    [switch]$Startup,
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # Invoke-WebRequest is very slow with the progress bar

$Repo = 'Hamonn/ghostlink'
$TaskName = 'GhostLink'
$Bin = Join-Path $InstallDir 'ghostlink.exe'

function Say([string]$msg) { Write-Host "ghostlink-install: $msg" }
function Have([string]$cmd) { [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }

# Windows PowerShell 5.1 may default to TLS 1.0, which GitHub refuses.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Get-UserPath { [Environment]::GetEnvironmentVariable('Path', 'User') }
function Set-UserPath([string]$value) { [Environment]::SetEnvironmentVariable('Path', $value, 'User') }
function Split-PathList([string]$list) { @($list -split ';' | Where-Object { $_ -ne '' }) }

function Remove-GhostLink {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Say 'removed the logon task'
    }
    Get-Process -Name ghostlink -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($InstallDir, [StringComparison]::OrdinalIgnoreCase) } |
        Stop-Process -Force -ErrorAction SilentlyContinue
    foreach ($f in @($Bin, "$Bin.old")) {
        if (Test-Path -LiteralPath $f) {
            Remove-Item -LiteralPath $f -Force
            Say "removed $f"
        }
    }
    # Only the folder itself, and only if nothing else is in it.
    if ((Test-Path -LiteralPath $InstallDir) -and -not (Get-ChildItem -LiteralPath $InstallDir -Force)) {
        Remove-Item -LiteralPath $InstallDir -Force
    }
    $kept = Split-PathList (Get-UserPath) | Where-Object { $_.TrimEnd('\') -ine $InstallDir.TrimEnd('\') }
    Set-UserPath ($kept -join ';')
    Say 'your identity, chats and received files were left in place:'
    Say "  $env:APPDATA\ghostlink, $env:USERPROFILE\Downloads\GhostLink"
}

if ($Uninstall) {
    Remove-GhostLink
    return
}

$Arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { 'amd64' }
    'ARM64' { 'arm64' }
    default { '' }
}

$Tmp = Join-Path ([IO.Path]::GetTempPath()) ("ghostlink-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Tmp | Out-Null

function Get-LatestTag {
    try {
        $rel = Invoke-RestMethod -UseBasicParsing -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'ghostlink-install' }
        return [string]$rel.tag_name
    } catch {
        return '' # 404 until the first release is published
    }
}

# Install-Release: download, verify and unpack a release.
# Returns @{ Exe = new binary; Tree = folder holding contrib\ }.
function Install-Release([string]$tag) {
    $ver = $tag.TrimStart('v')
    $archive = "ghostlink_${ver}_windows_${Arch}.zip"
    $base = "https://github.com/$Repo/releases/download/$tag"
    Say "downloading GhostLink $tag (windows/$Arch)"
    $zip = Join-Path $Tmp $archive
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile $zip
    $sums = Join-Path $Tmp 'checksums.txt'
    Invoke-WebRequest -UseBasicParsing -Uri "$base/checksums.txt" -OutFile $sums
    $want = (Get-Content -LiteralPath $sums | ForEach-Object {
            $f = $_ -split '\s+'
            if ($f.Count -ge 2 -and $f[1] -eq $archive) { $f[0] }
        } | Select-Object -First 1)
    if (-not $want) { throw "no checksum for $archive in checksums.txt" }
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
    if ($got -ne $want.ToLowerInvariant()) { throw "checksum mismatch for $archive (expected $want, got $got)" }
    Say 'checksum OK'
    $out = Join-Path $Tmp 'x'
    Expand-Archive -LiteralPath $zip -DestinationPath $out
    if (-not (Test-Path -LiteralPath (Join-Path $out 'ghostlink.exe'))) { throw 'the archive contains no ghostlink.exe' }
    return @{ Exe = (Join-Path $out 'ghostlink.exe'); Tree = $out }
}

# Install-FromSource: build from this checkout, or a fresh clone (the
# checkout is left untouched). Returns @{ Exe; Tree }.
function Install-FromSource {
    if (-not (Have 'go')) { throw 'building from source needs Go 1.27.5 or newer (winget install GoLang.Go, then open a new terminal)' }
    $src = ''
    if ($PSScriptRoot) {
        $mod = Join-Path (Split-Path -Parent $PSScriptRoot) 'go.mod'
        if ((Test-Path -LiteralPath $mod) -and (Select-String -LiteralPath $mod -Pattern '^module github.com/hamonn/ghostlink$' -Quiet)) {
            $src = Split-Path -Parent $PSScriptRoot
            Say "building from the checkout in $src"
        }
    }
    if (-not $src) {
        if (-not (Have 'git')) { throw 'building from source needs git (winget install Git.Git, then open a new terminal)' }
        $src = Join-Path $Tmp 'src'
        Say "cloning https://github.com/$Repo"
        $cloneArgs = @('clone', '--quiet', '--depth', '1')
        if ($Version) { $cloneArgs += @('--branch', $Version) }
        & git @cloneArgs "https://github.com/$Repo.git" $src
        if ($LASTEXITCODE -ne 0) { throw 'git clone failed' }
    }
    Say 'building (this takes a minute the first time)'
    $env:CGO_ENABLED = '0'
    Push-Location $src
    try {
        & go build -trimpath -o (Join-Path $Tmp 'ghostlink.exe') ./cmd/ghostlink
        if ($LASTEXITCODE -ne 0) { throw 'build failed' }
    } finally {
        Pop-Location
        Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    }
    return @{ Exe = (Join-Path $Tmp 'ghostlink.exe'); Tree = $src }
}

try {
    $got = $null
    if (-not $Source -and $Arch) {
        $tag = if ($Version) { $Version } else { Get-LatestTag }
        if ($tag) {
            $got = Install-Release $tag
        } else {
            Say 'no release published yet: building from source'
        }
    }
    if (-not $got) { $got = Install-FromSource }
    $new, $tree = $got.Exe, $got.Tree

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    # A running ghostlink.exe cannot be overwritten, but it can be renamed:
    # move it aside so the daemon keeps running the old version until restarted.
    if (Test-Path -LiteralPath $Bin) {
        $old = "$Bin.old"
        Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $old) {
            throw "an older GhostLink is still running from $old; stop it (or sign out and in) and run this again"
        }
        Move-Item -LiteralPath $Bin -Destination $old -Force
    }
    Copy-Item -LiteralPath $new -Destination $Bin -Force
    & $Bin --help *> $null
    if ($LASTEXITCODE -ne 0) { throw "the installed binary does not run: $Bin" }
    Say "installed $Bin"

    # PATH (user scope), and this session too.
    $entries = Split-PathList (Get-UserPath)
    if (-not ($entries | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
        Set-UserPath ((@($entries) + $InstallDir) -join ';')
        Say "added $InstallDir to your PATH (open a new terminal to use it)"
    }
    if (-not ((Split-PathList $env:Path) | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
        $env:Path = "$env:Path;$InstallDir"
    }

    if ($Startup) {
        $startupScript = Join-Path $tree 'contrib\windows\install-startup.ps1'
        if (-not (Test-Path -LiteralPath $startupScript)) { throw "startup script not found: $startupScript" }
        & $startupScript -Binary $Bin
    } elseif (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Say 'note: the logon task still runs the old version until you sign out and in again'
    }

    $keystore = Join-Path $env:APPDATA 'ghostlink\identity.key'
    Say 'next steps:'
    if (-not (Test-Path -LiteralPath $keystore)) {
        Say "  ghostlink init                 # create this device's identity"
    }
    if ($Startup) {
        Say '  ghostlink unlock               # unlock the background service'
    } else {
        Say '  ghostlink daemon --unlock      # run the node (or re-run with -Startup)'
    }
    Say '  ghostlink tui                  # open the terminal UI'
    Say 'the first time the daemon runs, allow ghostlink.exe through Windows Firewall on private networks'
} finally {
    Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue
}
