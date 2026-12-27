# PQP Vault v1.1.0 — Air-Gapped & Cross-Platform Installer Suite (`PQP-1.0`)

This suite packages **both** the **100% self-contained, CSP-locked air-gapped single-file HTML application** (`web/pqp_universal_app.html` — zero external `.js` files, zero servers, zero internet required) **and** native zero-Python desktop/CLI installer builders for **Windows 10/11 (`.exe` Setup Wizard, Portable `.exe`, & `.msi`)**, **Linux (`.deb`, static-runtime `.AppImage`, & `.tar.gz`)**, and **macOS (`.app`, `.dmg`, & `.pkg` for Apple Silicon & Intel)** — wired directly to **`tools/build_airgapped_html.py`** for deterministic pre-freeze hardening, publisher public-key pinning, and Category-5 `SLH-DSA-SHA2-256s` release sealing.

---

## 1. Zero-Build Immediate Use (Ready to Run Out of the Box)

1. **Air-Gapped Universal Single-File HTML App (`web/pqp_universal_app.html`):**
   Double-click `web/pqp_universal_app.html` directly from Explorer, Finder, or Linux Files (`file:///...`) even with Wi-Fi and Ethernet completely disconnected.
   * Click **`Verify Built-In Self-Test`** in the top header to execute deterministic NIST FIPS 205 `SLH-DSA-SHA2`, IETF RFC 9881 FIPS 204 `ML-DSA-65`, `SHA-2`/`SHAKE`, `AES-256-GCM`, and ISO 18004 QR Known-Answer Tests offline.
   * Enforces `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; ... connect-src 'none'; form-action 'none'">` so the browser engine blocks outbound network sockets at the C++/Rust engine layer.
2. **Pre-Built Debian / Ubuntu / Mint / WSL2 Package (`prebuilt/linux/pqp-vault-lite_1.1.0_all.deb`):**
   ```bash
   sudo apt install ./prebuilt/linux/pqp-vault-lite_1.1.0_all.deb
   pqp-vault          # Launches Tabbed Desktop GUI (bundles air-gapped pqp_universal_app.html)
   pqp-cli --version  # Runs Headless CLI (v1.1.0)
   ```

---

## 2. How Every OS Builder Automatically Hardens, Pins & Packages the Air-Gapped HTML

Each platform build script (`build_windows_installer.ps1`, `build_linux_installers.sh`, `build_macos_installers.sh`, and `.github/workflows/build_all_installers.yml`) runs **`tools/build_airgapped_html.py`** in two coordinated stages:

1. **Stage A — Pre-Freeze Audit & Publisher Public-Key Pinning (`--prepare-only`):**
   *Before* PyInstaller freezes any executable, `tools/build_airgapped_html.py` normalizes `web/pqp_universal_app.html` to Unix `LF` (`\n`), enforces the `connect-src 'none'` CSP header and `escapeHtml()` DOM sanitization, verifies zero external `http(s)://` URLs exist, and injects your Master Release Key's 64-hex `pub_key_sha256` into `OFFICIAL_RELEASE_PUBKEY_FP` inside **both** `web/pqp_universal_app.html` and `src/pqp_enterprise_desktop.py`. Consequently, every compiled `.exe`, `.deb`, `.AppImage`, `.app`, `.dmg`, and `.pkg` bundles the exact hardened air-gapped HTML and matching publisher key pin.
2. **Stage B — Post-Package Category-5 `SLH-DSA-SHA2-256s` Sealing & Out-of-Band Witnesses:**
   *After* Inno Setup / `dpkg-deb` / `hdiutil` finishes packaging, `tools/build_airgapped_html.py` copies `pqp_universal_app.html` alongside the finished installers in `dist/installers/`, seals all artifacts together under a single Category-5 `SLH-DSA-SHA2-256s` RFC 6962 Binary Merkle Root, and emits `RELEASE_WITNESS_AND_DNS.txt` (ready-to-publish RFC 1035 DNSSEC `TXT` record + Stage-0 OS commands) and `RELEASE_QR_WITNESS.html` (printable ISO 18004 vector SVG QR certificate).

---

## 3. Building Native Installers Across Windows, Linux & macOS

### A. Windows 10/11 (`.exe` Setup Wizard + Portable `.exe` + `.msi`)
Open PowerShell inside this unzipped folder on Windows 10/11 and run:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# Automatic build with ephemeral Category-5 SLH-DSA-SHA2-256s release seal:
.\packaging\windows\build_windows_installer.ps1 -AutoInstallInnoSetup

# Or build using your permanent offline Master Release Key (or -PinOnlyPubkeyFp "<64-hex>"):
.\packaging\windows\build_windows_installer.ps1 -ReleaseKeyPath "D:\offline_vault\master_256s.pqpkey.json" -Domain "yourdomain.example"
```
Outputs `PQP_Vault_Setup_1.1.0_win64.exe`, `PQP_Vault_Portable_1.1.0_win64.exe`, `pqp_universal_app.html`, `RELEASE_WITNESS_AND_DNS.txt`, `RELEASE_QR_WITNESS.html`, and `pqp_provenance/` in `dist\installers\`.

### B. Linux (`.deb` + FUSE2-Free Static-Runtime `.AppImage` + Non-Root `.tar.gz`)
Inside Ubuntu / Debian / WSL2 (`sudo apt install -y python3-tk binutils`), run:
```bash
./packaging/linux/build_linux_installers.sh
```
*(Optional env vars: `PQP_RELEASE_KEY_PATH=/path/to/master.pqpkey.json`, `PQP_OFFICIAL_PUBKEY_FP=<64-hex>`, `PQP_DOMAIN=yourdomain.example`.)*

### C. macOS (`.app` + Drag-to-Applications `.dmg` + Enterprise `.pkg`)
* **On a Mac:** Run `./packaging/macos/build_macos_installers.sh`.
* **Without a Mac (GitHub Actions Cloud Matrix):** Push this folder to a private or public GitHub repository and trigger `.github/workflows/build_all_installers.yml`. A `prepare-release-pin` job pins one unified public key across `windows-2025`, `ubuntu-24.04`, `macos-15` (`arm64`), and `macos-15-intel` (`x86_64`), and seals all 4 platform builds + `pqp_universal_app.html` into one unified Category-5 `SLH-DSA-SHA2-256s` release archive.

---

## 4. Standalone Air-Gapped HTML Release Ceremony (`tools/build_airgapped_html.py`)

To re-pin and seal `web/pqp_universal_app.html` standalone (with or without extra installer binaries):
```bash
python3 tools/build_airgapped_html.py \
  --input ./web/pqp_universal_app.html \
  --out-dir ./official_v1_1_0_release \
  --key ./offline_vault/my_master_256s.pqpkey.json \
  --generate-key \
  --param SLH-DSA-SHA2-256s \
  --domain yourdomain.example \
  --version-tag v1.1.0
```
