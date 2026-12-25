# Stops the hidden Flask background guard started by Run-Guard.ps1.
$ErrorActionPreference = "Stop"
$Dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PidFile = Join-Path $Dir "guard.pid"
if (Test-Path $PidFile) {
  $id = ((Get-Content $PidFile | Select-Object -First 1) -as [string]).Trim()
  try {
    Stop-Process -Id $id -Force -ErrorAction Stop
    Write-Output "Guard stopped (PID $id)."
  } catch {
    Write-Output "No process with PID $id (already stopped?)."
  }
  Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
} else {
  Write-Output "guard.pid not found -- nothing to stop (or close the Flask terminal manually)."
}
