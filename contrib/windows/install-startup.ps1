# Starts the GhostLink daemon at logon (Windows), as the current user.
#
#   powershell -ExecutionPolicy Bypass -File install-startup.ps1 [-Binary C:\path\to\ghostlink.exe]
#   ghostlink unlock          # the daemon starts locked
#
# Without -Binary it expects %LOCALAPPDATA%\Programs\ghostlink\ghostlink.exe
# (copy ghostlink.exe from the release zip there). The daemon is started
# through a hidden PowerShell window, so no console stays open; a window may
# flash briefly at logon.
#
# Remove it again with:
#   Unregister-ScheduledTask -TaskName GhostLink -Confirm:$false
#
# The task runs with your normal (not elevated) rights and only while you are
# logged on. To unlock automatically instead, set the user environment
# variable GHOSTLINK_PASSPHRASE_FILE to a file only you can read (this trades
# security for convenience).
param(
    [string]$Binary = (Join-Path $env:LOCALAPPDATA 'Programs\ghostlink\ghostlink.exe')
)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) {
    throw "ghostlink.exe not found at '$Binary'; pass -Binary <path>."
}
$Binary = (Resolve-Path -LiteralPath $Binary).Path  # the task needs an absolute path
$quoted = $Binary.Replace("'", "''")

$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -Command & '$quoted' daemon"
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -Hidden

Register-ScheduledTask -TaskName 'GhostLink' -Description 'GhostLink P2P daemon' `
    -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName 'GhostLink'
Write-Host "GhostLink will start at logon. Run 'ghostlink unlock' now."
