# Records the live demo as a video: screen capture with ffmpeg while
# scripts/demo.ps1 runs unattended in its own maximized terminal window.
#   .\scripts\record-demo.ps1                      # -> livrables\HelpDesk_Live_Demo.mp4
#   .\scripts\record-demo.ps1 -Pace 6 -Part detection
# Before: .\scripts\demo.ps1 -Part check (all OK), Chrome open and signed in to
# GitLab and Grafana. Do not use the PC while it records: the whole screen is filmed.
param(
    [string]$Out = "livrables\HelpDesk_Live_Demo.mp4",
    [int]$Pace = 5,
    [ValidateSet("all", "pipeline", "hardened", "detection")][string]$Part = "all",
    [int]$Fps = 15
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
if (-not (Get-Command ffmpeg -ErrorAction SilentlyContinue)) { throw "ffmpeg not found (winget install Gyan.FFmpeg)" }
New-Item -ItemType Directory -Force reports, (Split-Path $Out -Parent) | Out-Null
$raw = Join-Path (Resolve-Path reports) "demo-raw.mkv"
Remove-Item $raw -ErrorAction SilentlyContinue

# 1. start the screen capture (stdin kept so that 'q' stops it cleanly)
$psi = [Diagnostics.ProcessStartInfo]::new("ffmpeg")
$psi.Arguments = "-hide_banner -loglevel error -y -f gdigrab -framerate $Fps -draw_mouse 0 -i desktop " +
                 "-c:v libx264 -preset ultrafast -crf 20 -pix_fmt yuv420p `"$raw`""
$psi.UseShellExecute = $false; $psi.RedirectStandardInput = $true; $psi.CreateNoWindow = $true
$rec = [Diagnostics.Process]::Start($psi)
Start-Sleep 2
Write-Host "Recording... ($raw)"

# 2. run the demo unattended in a visible, maximized window
$demoArgs = "-NoLogo -NoProfile -ExecutionPolicy Bypass -Command `"`$Host.UI.RawUI.WindowTitle='HelpDesk demo'; " +
            "Set-Location '$PWD'; Clear-Host; & .\scripts\demo.ps1 -Part $Part -Pace $Pace -Yes; Start-Sleep 4`""
$demo = Start-Process pwsh -ArgumentList $demoArgs -WindowStyle Maximized -PassThru
$demo.WaitForExit()

# 3. stop the capture and make a web-friendly MP4
$rec.StandardInput.Write("q"); $rec.StandardInput.Close()
if (-not $rec.WaitForExit(30000)) { $rec.Kill() }
# crop the Windows taskbar off the bottom of the frame
Add-Type -AssemblyName System.Windows.Forms
$scr = [System.Windows.Forms.Screen]::PrimaryScreen
$h = [int](ffprobe -v error -select_streams v:0 -show_entries stream=height -of csv=p=0 $raw)
$bar = [int][Math]::Ceiling(($scr.Bounds.Height - $scr.WorkingArea.Height) * $h / $scr.Bounds.Height)
$bar += $bar % 2
ffmpeg -hide_banner -loglevel error -y -i $raw -vf "crop=iw:ih-${bar}:0:0" -c:v libx264 -preset slow -crf 24 -pix_fmt yuv420p -movflags +faststart $Out
$len = [double](ffprobe -v error -show_entries format=duration -of csv=p=0 $Out)
Write-Host ("Video: {0}  ({1:N0} s, {2:N1} MB)" -f $Out, $len, ((Get-Item $Out).Length / 1MB))
