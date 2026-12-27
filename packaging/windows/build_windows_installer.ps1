<#
.SYNOPSIS
  One-Command Windows 10/11 Builder for PQP Vault v1.1.0 Setup (.exe), Portable (.exe),
  and Air-Gapped CSP-Locked HTML Edition (`pqp_universal_app.html`) with Category-5 SLH-DSA-SHA2-256s Seal.
#>
param(
    [switch]$AutoInstallInnoSetup = $false,
    [switch]$BuildPortableOneFile = $true,
    [switch]$IncludeLiboqs = $false,
    [string]$ReleaseKeyPath = "",
    [string]$PinOnlyPubkeyFp = "",
    [string]$Domain = "pqpvault.example"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $RepoRoot

Write-Host "=== [1/6] Preparing Clean Windows Build Virtual Environment ===" -ForegroundColor Cyan
if (-not (Test-Path ".venv_win_build")) {
    py -3 -m venv .venv_win_build
}
$PyExe  = Join-Path $RepoRoot ".venv_win_build\Scripts\python.exe"
$PyiExe = Join-Path $RepoRoot ".venv_win_build\Scripts\pyinstaller.exe"

& $PyExe -m pip install --upgrade pip
& $PyExe -m pip install -r requirements.txt
if ($IncludeLiboqs) {
    & $PyExe -m pip install liboqs-python
}

New-Item -ItemType Directory -Force -Path "dist\installers" | Out-Null

# Prepare release key (or air-gapped public-key pin) BEFORE PyInstaller freezes web\pqp_universal_app.html & src\pqp_enterprise_desktop.py!
$EphemeralKey = $false
if ($PinOnlyPubkeyFp -ne "") {
    Write-Host "=== [2/6] Auditing CSP Air-Gapped HTML & Pinning Offline Public Key ($PinOnlyPubkeyFp) ===" -ForegroundColor Cyan
    & $PyExe "tools\build_airgapped_html.py" --prepare-only `
        --input "web\pqp_universal_app.html" `
        --html-out "web\pqp_universal_app.html" `
        --pin-desktop-py "src\pqp_enterprise_desktop.py" `
        --pin-only-fp $PinOnlyPubkeyFp
} else {
    if ($ReleaseKeyPath -eq "") {
        $EphemeralKey = $true
        $ReleaseKeyPath = "dist\installers\_ephemeral_master_256s.pqpkey.json"
        $env:PQP_BUILD_SEAL_PASS = "pqp-win-release-" + [guid]::NewGuid().ToString("N")
        Write-Host "=== [2/6] Minting Category-5 SLH-DSA-SHA2-256s Release Key & Hardening Air-Gapped HTML ===" -ForegroundColor Cyan
        & $PyExe "tools\build_airgapped_html.py" --prepare-only `
            --input "web\pqp_universal_app.html" `
            --html-out "web\pqp_universal_app.html" `
            --pin-desktop-py "src\pqp_enterprise_desktop.py" `
            --key $ReleaseKeyPath --generate-key --param SLH-DSA-SHA2-256s `
            --passphrase-env PQP_BUILD_SEAL_PASS --out-dir "dist\installers"
    } else {
        Write-Host "=== [2/6] Hardening Air-Gapped HTML & Pinning Master Release Key ($ReleaseKeyPath) ===" -ForegroundColor Cyan
        & $PyExe "tools\build_airgapped_html.py" --prepare-only `
            --input "web\pqp_universal_app.html" `
            --html-out "web\pqp_universal_app.html" `
            --pin-desktop-py "src\pqp_enterprise_desktop.py" `
            --key $ReleaseKeyPath --passphrase-env PQP_BUILD_SEAL_PASS --out-dir "dist\installers"
    }
}

Write-Host "=== [3/6] Freezing PQP_Vault_Desktop.exe + pqp-cli.exe (Bundling Air-Gapped HTML) ===" -ForegroundColor Cyan
& $PyiExe --noconfirm --clean packaging\windows\PQP_Vault_Windows.spec

if ($BuildPortableOneFile) {
    Write-Host "=== [3b/6] Freezing Zero-Install Portable Single-File .exe ===" -ForegroundColor Cyan
    & $PyiExe --noconfirm --clean packaging\windows\PQP_Vault_Portable_OneFile.spec
    if (Test-Path "dist\PQP_Vault_Portable_1.1.0_win64.exe") {
        Copy-Item "dist\PQP_Vault_Portable_1.1.0_win64.exe" "dist\installers\" -Force
    }
}

Write-Host "=== [4/6] Running Smoke Test on Frozen Windows pqp-cli.exe ===" -ForegroundColor Cyan
& "dist\PQP_Vault\pqp-cli.exe" --version

Write-Host "=== [5/6] Compiling Windows Setup Wizard (PQP_Vault_Setup_1.1.0_win64.exe) ===" -ForegroundColor Cyan
$IsccCandidates = @(
    "$env:ProgramFiles\Inno Setup 7\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 7\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)
$IsccExe = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $IsccExe -and $AutoInstallInnoSetup) {
    Write-Host "Installing Inno Setup 7 via winget..." -ForegroundColor Yellow
    winget install --id JRSoftware.InnoSetup.7 -e --accept-package-agreements --accept-source-agreements
    $IsccExe = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}

if ($IsccExe) {
    Write-Host "Found Inno Setup Compiler: $IsccExe" -ForegroundColor Green
    & $IsccExe "packaging\windows\PQP_Vault_Installer.iss"
} else {
    Write-Warning "Inno Setup (ISCC.exe) not found. Install via: winget install --id JRSoftware.InnoSetup.7 -e"
    Compress-Archive -Path "dist\PQP_Vault\*" -DestinationPath "dist\installers\PQP_Vault_1.1.0_win64_bundle.zip" -Force
}

if ($env:PQP_CODESIGN_PFX -and (Test-Path $env:PQP_CODESIGN_PFX)) {
    $SignTool = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($SignTool) {
        Get-ChildItem "dist\installers\*.exe" | ForEach-Object {
            & $SignTool.Source sign /fd SHA256 /f $env:PQP_CODESIGN_PFX /p $env:PQP_CODESIGN_PASS `
                /tr http://timestamp.digicert.com /td SHA256 $_.FullName
        }
    }
}

if ($PinOnlyPubkeyFp -eq "") {
    Write-Host "=== [6/6] Sealing Air-Gapped HTML + Windows Installers Under Category-5 SLH-DSA-SHA2-256s ===" -ForegroundColor Cyan
    & $PyExe "tools\build_airgapped_html.py" --no-zip `
        --input "web\pqp_universal_app.html" `
        --extra-files "dist\installers" `
        --out-dir "dist\installers" `
        --ledger-subdir "pqp_provenance" `
        --key $ReleaseKeyPath `
        --passphrase-env PQP_BUILD_SEAL_PASS `
        --domain $Domain `
        --version-tag "v1.1.0" `
        --note "Windows v1.1.0 Release (Setup .exe + Portable .exe + Air-Gapped HTML)"
    if ($EphemeralKey) {
        Remove-Item $ReleaseKeyPath -Force -ErrorAction SilentlyContinue
        Remove-Item Env:\PQP_BUILD_SEAL_PASS -ErrorAction SilentlyContinue
    }
} else {
    Copy-Item "web\pqp_universal_app.html" "dist\installers\pqp_universal_app.html" -Force
    Write-Host "=== [6/6] Offline Pin Mode Complete — Transfer dist\installers to Air-Gapped Machine to Sign ===" -ForegroundColor Yellow
}

Write-Host "`nDONE! Windows v1.1.0 installers, air-gapped HTML & DNS/QR witnesses are in: $RepoRoot\dist\installers" -ForegroundColor Green
Get-ChildItem "dist\installers"
