param([string]$cmd = "help")
$dir = $PSScriptRoot
$urlFile = "$dir\aiss.url.txt"
$url = (Get-Content $urlFile -ErrorAction SilentlyContinue | Select-Object -First 1)
if (-not $url) { $url = "http://127.0.0.1:8179" }
$base = ($url -replace '/[^/]*$', '')

function Banner {
  Clear-Host
  $art = @(
"     _    ___ ____ ____  ",
"    / \  |_ _/ ___/ ___| ",
"   / _ \  | |\___ \___ \ ",
"  / ___ \ | | ___) |__) |",
" /_/   \_\___|____/____/ ")
  $c = 'DarkCyan','Cyan','Cyan','White','White'
  for ($i = 0; $i -lt $art.Count; $i++) {
    Write-Host $art[$i] -ForegroundColor $c[$i]
    Start-Sleep -Milliseconds 60
  }
  Write-Host "  Agentic AI Security System  v1.0.0`n" -ForegroundColor DarkGray
}

function Step($t) { Write-Host -NoNewline "  [" ; Write-Host -NoNewline "...." -ForegroundColor Yellow; Write-Host -NoNewline "] $t" }
function Ok   { Write-Host "`r  [" -NoNewline; Write-Host " OK " -ForegroundColor Green -NoNewline; Write-Host "]" }
function Fail ($m) { Write-Host "`r  [FAIL] $m" -ForegroundColor Red }

# ── Locate the Electron executable ────────────────────────────────────────
function Find-Electron {
  # 1. Beside the aiss.cmd in the install dir (packed build drops it here)
  $candidates = @(
    "$dir\AISS.exe",
    "$dir\aiss.exe",
    "$dir\electron\AISS.exe"
  )
  foreach ($c in $candidates) {
    if (Test-Path $c) { return $c }
  }
  # 2. Globally installed Electron (dev / unpacked scenario)
  $npx = Get-Command npx -ErrorAction SilentlyContinue
  if ($npx) { return $null }   # will use npx electron fallback
  return $null
}

# ── Wait for the HTTP server to respond ───────────────────────────────────
function Wait-Server ($baseUrl, $maxSeconds = 30) {
  $deadline = (Get-Date).AddSeconds($maxSeconds)
  while ((Get-Date) -lt $deadline) {
    try {
      $r = Invoke-WebRequest $baseUrl -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
      return $true
    } catch { Start-Sleep -Milliseconds 500 }
  }
  return $false
}

switch ($cmd) {

  "start" {
    Banner

    # ── 1. Launch Electron (which starts the Node agent + serves the UI) ──
    Step "Starting AISS Electron shell"
    $exePath = Find-Electron

    if ($exePath) {
      # Packed Electron .exe — launch detached so the terminal is free
      Start-Process -FilePath $exePath -WindowStyle Hidden
      Ok
    } else {
      # Dev / unpacked: try npx electron from the install dir
      $projectRoot = Split-Path -Parent $dir   # installer/files → installer → project root
      $agentDir = Join-Path $projectRoot "agent"
      if (Test-Path (Join-Path $agentDir "electron.js")) {
        Start-Process -FilePath "cmd" `
          -ArgumentList "/c npx electron `"$agentDir`"" `
          -WorkingDirectory $agentDir `
          -WindowStyle Hidden
        Ok
      } else {
        # Last resort: open the URL directly (agent assumed already running)
        Write-Host "`r  [INFO] Electron not found — opening browser fallback" -ForegroundColor Yellow
      }
    }

    # ── 2. Wait for the HTTP server ───────────────────────────────────────
    Step "Waiting for AISS console to respond"
    $online = Wait-Server $base 30
    if ($online) { Ok } else { Fail "Console did not respond within 30 s"; exit 1 }

    # ── 3. Open the dashboard ─────────────────────────────────────────────
    Step "Opening Defense Console"
    $edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    if (!(Test-Path $edge)) { $edge = "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe" }
    if (Test-Path $edge) {
      Start-Process $edge "--app=$url --window-size=1400,900"
    } else {
      Start-Process $url
    }
    Ok

    Write-Host "`n  AISS is running. Monitoring 24/7 while the console is open.`n" -ForegroundColor Green
  }

  "stop" {
    Banner
    Step "Stopping AISS processes"
    $killed = $false
    @("AISS", "aiss", "electron") | ForEach-Object {
      $procs = Get-Process -Name $_ -ErrorAction SilentlyContinue
      if ($procs) { $procs | Stop-Process -Force; $killed = $true }
    }
    if ($killed) { Ok; Write-Host "  AISS stopped." -ForegroundColor Yellow }
    else         { Write-Host "`r  [INFO] No AISS processes found." -ForegroundColor DarkGray }
  }

  "status" {
    Banner
    try {
      $r = Invoke-WebRequest $base -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
      Write-Host "  Console online ($($r.StatusCode)) at $base" -ForegroundColor Green
    } catch {
      Write-Host "  Console offline — run: aiss start" -ForegroundColor Red
    }
    # Show running processes
    $procs = @("AISS","aiss","electron") | ForEach-Object { Get-Process -Name $_ -ErrorAction SilentlyContinue }
    if ($procs) {
      Write-Host "  Processes: $($procs.Name -join ', ')" -ForegroundColor Cyan
    }
  }

  "open" {
    Start-Process $url
  }

  "logs" {
    $logDir = "$env:LOCALAPPDATA\AISS\logs"
    if (Test-Path $logDir) {
      $latest = Get-ChildItem $logDir -Filter "*.log" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
      if ($latest) { Get-Content $latest.FullName -Tail 60 }
      else         { Write-Host "No log files found in $logDir" -ForegroundColor Yellow }
    } else {
      Write-Host "Log directory not found: $logDir" -ForegroundColor Yellow
      Write-Host "Check the Electron DevTools console for runtime output." -ForegroundColor DarkGray
    }
  }

  "uninstall" {
    $p = [Environment]::GetEnvironmentVariable('Path', 'User')
    [Environment]::SetEnvironmentVariable(
      'Path',
      (($p -split ';') | Where-Object { $_ -and $_ -ne $dir }) -join ';',
      'User'
    )
    Remove-Item "$([Environment]::GetFolderPath('Desktop'))\AISS.lnk" -ErrorAction SilentlyContinue
    Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\AISS.lnk" -ErrorAction SilentlyContinue
    Remove-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AISS' -Recurse -ErrorAction SilentlyContinue
    Write-Host "AISS removed from PATH and shortcuts deleted." -ForegroundColor Yellow
    Write-Host "You can now delete: $dir" -ForegroundColor DarkGray
  }

  default {
    Banner
    Write-Host "  Usage:  aiss <command>`n" -ForegroundColor White
    Write-Host "  Commands:" -ForegroundColor DarkGray
    Write-Host "    start      Launch AISS and open the Defense Console"
    Write-Host "    stop       Stop all AISS processes"
    Write-Host "    status     Check if the console is online"
    Write-Host "    open       Open the console in your browser"
    Write-Host "    logs       Show recent log output"
    Write-Host "    uninstall  Remove AISS shortcuts and PATH entry"
    Write-Host ""
  }
}
