$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "1. Building frontend production bundle..."
Push-Location (Join-Path $Root "frontend")
npm run build
Pop-Location

Write-Host "2. Ensuring CyberPulse ML models are trained and evaluated..."
Push-Location (Join-Path $Root "backend")
python -c "from config import Config; from ml.train_models import train_and_evaluate; train_and_evaluate(Config.CYBERPULSE_MODELS_DIR)"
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
