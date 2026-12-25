# Creates a Windows Startup shortcut so the guard auto-starts at logon.
# Run once. Delete the shortcut to uninstall.
$ErrorActionPreference = "Stop"
$Dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Target = Join-Path $Dir "Run-Guard.ps1"
$Startup = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup"
$Link = Join-Path $Startup "CyberShield Guard.lnk"
$sh = New-Object -ComObject WScript.Shell
$sc = $sh.CreateShortcut($Link)
$sc.TargetPath = "powershell.exe"
$sc.Arguments = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $Target + '"'
$sc.WorkingDirectory = $Dir
$sc.Description = "CyberShield Gmail background guard (Windows alerts without opening the browser)"
$sc.Save()
Write-Output ("Installed: " + $Link)
Write-Output "The guard will now start automatically at every logon. Delete that shortcut to uninstall."
