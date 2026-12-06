$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "1. Building frontend production bundle..."
Push-Location (Join-Path $Root "frontend")
npm run build
Pop-Location

Write-Host "2. Verifying CyberPulse ML models and evaluation report..."
Push-Location (Join-Path $Root "backend")
python -c "from detection.ml_engine import ensure_cyberpulse_models; ensure_cyberpulse_models()"
Pop-Location

Write-Host "3. Packaging standalone executable with PyInstaller..."
if (Get-Command pyinstaller -ErrorAction SilentlyContinue) {
    Push-Location $Root
    pyinstaller --noconfirm (Join-Path $Root "installer\CyberPulse.spec")
    Pop-Location
} else {
    Write-Warning "PyInstaller not installed. Install via 'pip install pyinstaller' to build CyberPulse.exe."
}

$Iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
if (Test-Path $Iscc) {
    Write-Host "4. Building Windows installer via Inno Setup..."
    & $Iscc (Join-Path $Root "installer\CyberPulseSetup.iss")
} else {
    Write-Warning "Inno Setup 6 ISCC.exe not found; skipping .exe installer compilation."
}
