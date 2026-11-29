# Creates a desktop shortcut that launches the UniThreat app.
# Run once: powershell -ExecutionPolicy Bypass -File scripts\install_shortcut.ps1
$root = Split-Path -Parent $PSScriptRoot
$launcher = Join-Path $root "UniThreat.vbs"
if (-not (Test-Path -LiteralPath $launcher)) {
    throw "Launcher not found: $launcher"
}

$desktop = [Environment]::GetFolderPath("Desktop")
$shortcutPath = Join-Path $desktop "UniThreat.lnk"
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = "$env:WINDIR\System32\wscript.exe"
$shortcut.Arguments = "`"$launcher`""
$shortcut.WorkingDirectory = $root
$shortcut.Description = "UniThreat - AI threat detection for unidirectional IP traffic"
$shortcut.IconLocation = "$env:WINDIR\System32\shell32.dll,168"
$shortcut.Save()
Write-Host "Desktop shortcut created: $shortcutPath"
