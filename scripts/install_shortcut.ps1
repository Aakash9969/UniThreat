# Creates a desktop shortcut for UniThreat.
# Run once: powershell -ExecutionPolicy Bypass -File scripts\install_shortcut.ps1
# For a custom install location: powershell -File scripts\install_shortcut.ps1 `
#   -ExePath "C:\Apps\UniThreat\UniThreat.exe"
param(
    [string]$ExePath = ""
)

$root = Split-Path -Parent $PSScriptRoot
$installedExe = $null

if ($ExePath) {
    if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
        throw "UniThreat executable was not found: $ExePath"
    }
    $installedExe = (Resolve-Path -LiteralPath $ExePath).Path
} else {
    $uninstallRoots = @(
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    foreach ($rootKey in $uninstallRoots) {
        $entry = Get-ItemProperty -Path $rootKey -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq "UniThreat" } |
            Select-Object -First 1
        if (-not $entry -or -not $entry.InstallLocation) { continue }
        $candidate = Join-Path $entry.InstallLocation "UniThreat.exe"
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $installedExe = (Resolve-Path -LiteralPath $candidate).Path
            break
        }
    }
    if (-not $installedExe) {
        $defaultExe = Join-Path $env:LOCALAPPDATA "Programs\UniThreat\UniThreat.exe"
        if (Test-Path -LiteralPath $defaultExe -PathType Leaf) {
            $installedExe = (Resolve-Path -LiteralPath $defaultExe).Path
        }
    }
}

$sourceLauncher = Join-Path $root "UniThreat.vbs"
$icon = Join-Path $root "packaging\unithreat.ico"

if ($installedExe) {
    $target = $installedExe
    $arguments = ""
    $workingDirectory = Split-Path -Parent $installedExe
    $shortcutIcon = "$installedExe,0"
} elseif (Test-Path -LiteralPath $sourceLauncher) {
    $target = "$env:WINDIR\System32\wscript.exe"
    $arguments = "`"$sourceLauncher`""
    $workingDirectory = $root
    $shortcutIcon = if (Test-Path -LiteralPath $icon) { "$icon,0" } else { "" }
} else {
    throw "UniThreat is not installed and the source launcher was not found."
}

$desktop = [Environment]::GetFolderPath("Desktop")
$shortcutPath = Join-Path $desktop "UniThreat.lnk"
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $target
$shortcut.Arguments = $arguments
$shortcut.WorkingDirectory = $workingDirectory
$shortcut.Description = "UniThreat - AI threat detection for unidirectional IP traffic"
if ($shortcutIcon) {
    $shortcut.IconLocation = $shortcutIcon
}
$shortcut.Save()
Write-Host "Desktop shortcut created: $shortcutPath"
