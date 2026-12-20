<#
.SYNOPSIS
  SecPulse one-command demo (Windows PowerShell).

.DESCRIPTION
  Runs the full pipeline against the bundled vulnerable target, then retests
  against the patched variant:
    recon -> pentest checks -> bug chaining -> PoC report -> SOC detection -> retest
  Everything is strictly local (127.0.0.1). No external systems are touched.

.EXAMPLE
  .\scripts\run_demo.ps1
  $env:TARGET_PORT=8090; .\scripts\run_demo.ps1
#>
$ErrorActionPreference = "Stop"

$Root    = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$Port    = if ($env:TARGET_PORT) { $env:TARGET_PORT } else { "8080" }
$Target  = "http://127.0.0.1:$Port"
$Py      = if ($env:PYTHON) { $env:PYTHON } else { "python" }
$LogDir  = Join-Path $Root "demo_target\logs"
$LogFile = Join-Path $LogDir "access.jsonl"
$ReconBin = Join-Path $Root "bin\secpulse-recon.exe"

New-Item -ItemType Directory -Force -Path (Join-Path $Root "bin"), (Join-Path $Root "reports"), $LogDir | Out-Null
"" | Set-Content $LogFile

$script:AppProc = $null

function Write-Step($m) { Write-Host "`n==> $m" -ForegroundColor Cyan }

function Wait-Health {
  for ($i = 0; $i -lt 30; $i++) {
    try { Invoke-WebRequest -UseBasicParsing "$Target/health" -TimeoutSec 2 | Out-Null; return } catch { Start-Sleep -Milliseconds 300 }
  }
  throw "demo target did not become healthy on $Target"
}

function Start-App($Patched, $Log) {
  $env:PATCHED = $Patched; $env:LOG_FILE = $Log; $env:HOST = "127.0.0.1"; $env:PORT = $Port
  $script:AppProc = Start-Process -FilePath $Py -ArgumentList "demo_target/app.py" -PassThru -NoNewWindow
}

function Stop-App {
  if ($script:AppProc -and -not $script:AppProc.HasExited) { Stop-Process -Id $script:AppProc.Id -Force -ErrorAction SilentlyContinue }
  $script:AppProc = $null; Start-Sleep -Seconds 1
}

try {
  # 0. Build the Go recon binary (optional).
  if (Get-Command go -ErrorAction SilentlyContinue) {
    Write-Step "Building Go recon binary"
    Push-Location (Join-Path $Root "cmd\secpulse-recon")
    $env:GOFLAGS = "-mod=mod"; & go build -o $ReconBin .
    Pop-Location
  } else {
    Write-Host "go not found — recon will be skipped (Python pipeline still runs)."
    $ReconBin = ""
  }

  # 1. Vulnerable target.
  Write-Step "Starting vulnerable demo target on $Target"
  Start-App "false" $LogFile
  Wait-Health

  # 2. Brute-force traffic.
  Write-Step "Generating brute-force login traffic"
  for ($i = 1; $i -le 7; $i++) {
    try {
      Invoke-WebRequest -UseBasicParsing -Method Post "$Target/login" `
        -Headers @{ "Content-Type" = "application/json"; "X-Forwarded-For" = "203.0.113.9" } `
        -Body "{""username"":""admin"",""password"":""wrong$i""}" -TimeoutSec 3 | Out-Null
    } catch {}
  }

  # 3. Full pipeline.
  Write-Step "Running SecPulse full pipeline (vulnerable target)"
  $reconArgs = @()
  if ($ReconBin) { $reconArgs = @("--recon-bin", $ReconBin) }
  & $Py -m secpulse.cli --target $Target --logs $LogFile @reconArgs

  Stop-App

  # 4. Patched target + retest.
  Write-Step "Starting PATCHED demo target for retest"
  Start-App "true" (Join-Path $LogDir "patched.jsonl")
  Wait-Health

  Write-Step "Running SecPulse retest (patched target)"
  & $Py -m secpulse.cli --retest --target $Target
  $RetestRc = $LASTEXITCODE

  Stop-App

  Write-Step "Done. Reports in .\reports\"
  Get-ChildItem reports | Select-Object -ExpandProperty Name
  Write-Host "`nRetest exit code: $RetestRc (0 = all previously-failing checks now fixed)"
}
finally {
  Stop-App
}
