# CyberShield background guard launcher (no browser needed).
# Starts Flask hidden via pythonw so Gmail Windows alerts arrive even with
# the browser closed. Flask itself must stay running: minimizing is fine,
# closing/stopping it (or reboot) stops the alerts until started again.
# For auto-start at logon, run Install-Startup.ps1 once.
$ErrorActionPreference = "Stop"
$Dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$App = Join-Path $Dir "app.py"
$PidFile = Join-Path $Dir "guard.pid"
$LogFile = Join-Path $Dir "guard.log"

# Already running? (port 5000 answering = guard alive)
try {
  $tcp = New-Object Net.Sockets.TcpClient
  $iar = $tcp.BeginConnect("127.0.0.1", 5000, $null, $null)
  if ($iar.AsyncWaitHandle.WaitOne(1500) -and $tcp.Connected) {
    $tcp.Close()
    Write-Output "Guard already running (port 5000 open). Nothing to do."
    exit 0
  }
  $tcp.Close()
} catch { }

$pyw = $null
foreach ($c in @("pythonw", "python")) {
  try { $cmd = Get-Command $c -ErrorAction Stop; $pyw = $cmd.Source; break } catch { }
}
if (-not $pyw) { Write-Output "ERROR: Python not found in PATH."; exit 1 }

$p = Start-Process -FilePath $pyw -ArgumentList "`"$App`"" `
  -WorkingDirectory $Dir -WindowStyle Hidden `
  -RedirectStandardOutput $LogFile -PassThru
Set-Content -Path $PidFile -Value $p.Id
Write-Output ("Guard started, PID " + $p.Id + ". Log: " + $LogFile)
Write-Output "You can close the browser now -- alerts keep coming while this runs."
