# PQP Vault (`PQP-1.0`) — Standalone Air-Gapped & Cross-Platform Post-Quantum Provenance

**Zero-Cloud, Zero-Server Digital Provenance, Batch File Integrity, Causal Hash-Chaining, and Paper QR Witnessing — Powered by NIST FIPS 205 (`SLH-DSA-SHA2`) + FIPS 204 (`ML-DSA-65`) + RFC 6962 Binary Merkle Trees.**

[![Latest Immutable Release](https://img.shields.io/badge/Download_v1.1.0-Immutable_Release-0284c7?style=for-the-badge)](https://github.com/ircdfkm/pqp-vault/releases/latest)
[![Post-Quantum Standards](https://img.shields.io/badge/NIST-FIPS_205_%2B_FIPS_204-10b981?style=for-the-badge)](https://github.com/ircdfkm/pqp-vault/releases/latest)

---

## 1. Download for Your Device

Go to **[Releases (`/releases/latest`)](https://github.com/ircdfkm/pqp-vault/releases/latest)** and download the edition matching your device:

* **Any Device / Air-Gapped Browser (`pqp_universal_app.html` or `PQP_Vault_v1.1.0_AirGapped_HTML_Bundle.zip`)**
  * Single self-contained HTML file (~125 KB). Double-click to run offline in any modern desktop or mobile browser (`file:///...`) with Wi-Fi and Ethernet disconnected. Enforces a strict browser `Content-Security-Policy` (`connect-src 'none'`) blocking outbound network sockets.
* **Windows 10 / 11 (`x64`)**
  * **Standard Setup Wizard:** `PQP_Vault_Setup_1.1.0_win64.exe` (installs Desktop GUI, `pqp-cli.exe`, Start Menu shortcuts, and Air-Gapped HTML app).
  * **Zero-Install Portable:** `PQP_Vault_Portable_1.1.0_win64.exe` (runs directly from a folder or USB drive without installation).
* **macOS (Apple Silicon `arm64` & Intel `x86_64`)**
  * **Desktop Drag-to-Applications:** `PQP_Vault_1.1.0_macOS_<arm64|x86_64>.dmg` (includes `PQP Vault.app` and `pqp_universal_app.html`).
  * **Enterprise / CLI Installer:** `PQP_Vault_1.1.0_macOS_<arm64|x86_64>.pkg` (installs `/Applications/PQP Vault.app` and `/usr/local/bin/pqp-cli`).
* **Linux (`x86_64` / Debian / Ubuntu / Mint / WSL2)**
  * **Debian / Ubuntu Package:** `pqp-vault_1.1.0_amd64.deb` (`sudo apt install ./pqp-vault_1.1.0_amd64.deb`).
  * **Universal Portable AppImage:** `PQP_Vault-1.1.0-x86_64.AppImage` (`chmod +x` and run; no FUSE2 required).
  * **Non-Root Tarball:** `pqp-vault-1.1.0-linux-x86_64.tar.gz` (includes `./install_user.sh` for `~/.local` install without `sudo`).

---

## 2. Stage-0 Anti-Tamper Verification (Run Once on Your First Download)

Never rely on an unverified executable or HTML file to verify *itself* on initial download. Authenticate your very first ("Genesis") copy of `pqp_universal_app.html` using your operating system's built-in `SHA-256` utility before opening it:

* **Windows PowerShell:**
  ```powershell
  (Get-FileHash .\pqp_universal_app.html -Algorithm SHA256).Hash.ToLower()
  ```
* **macOS Terminal:**
  ```bash
  shasum -a 256 ./pqp_universal_app.html
  ```
* **Linux / WSL2 Terminal:**
  ```bash
  sha256sum ./pqp_universal_app.html
  ```

Compare the output against the **`v1.1.0` Official Publisher Hashes**:
* **`pqp_universal_app.html` Exact `SHA-256` (`124,874` bytes):**
  `d5a4b9a7b9391df44867d5e8c6d93def126418ce9b6184ce1f5e74868a8f4544`
* **Official Publisher Master Release Key (`SLH-DSA-SHA2-256s` Public Key `SHA-256`, pinned inside the app):**
  `c9da96dc5f768435a82a6c5e7bb48866f800109598e936c410448187dbfcbd29`

**Inductive Verification for All Installers & Future Updates:**
Once your local copy of `pqp_universal_app.html` matches the `SHA-256` above, save it locally. You can drop any installer (`.exe`, `.dmg`, `.pkg`, `.deb`, `.AppImage`) or future `v1.2.0+` update alongside its `.pqp.json` receipt into **Tab 2 (`Verify File or Receipt`)**, click **`Pin Embedded Publisher Release Key`**, and verify its Category-5 `SLH-DSA-SHA2-256s` post-quantum signature offline before running it.

---

## 3. What PQP Vault Does — and How It Solves Post-Quantum Signature Bloat

Classical digital signatures (`RSA`, `ECDSA`, `Ed25519`) rely on number-theoretic problems vulnerable to sufficiently capable quantum computers running Shor's algorithm. **NIST FIPS 205 (`SLH-DSA`, SPHINCS+)** eliminates algebraic lattice and number-theoretic assumptions—relying solely on cryptographic hash security (`SHA-256` / `SHA-512`)—but naive per-file `SLH-DSA` signatures range from `7,856` to `29,792` bytes and require heavy hypertree hashing.

PQP Vault makes stateless hash-based post-quantum provenance practical across single files or multi-thousand-file archives through five mechanisms:

1. **RFC 6962 Binary Merkle-Tree Amortization (`O(1/N)` Footprint):**
   Files are hashed locally in RAM into domain-separated leaves (`0x00 || SHA256(file)`), paired upward via `0x01 || Left || Right` without odd-leaf duplication, and signed **once** at the 32-byte Merkle root. Across 1,024 files, each file's inclusion path is just **320 bytes** and a `7,856`-byte `SLH-DSA-SHA2-128s` signature amortizes to roughly **7.7 bytes per file**.
2. **Dual-Assumption Hybrid Co-Signing (`SLH-DSA` + `ML-DSA-65`):**
   Optionally co-signs every canonical manifest with both hash-based **NIST FIPS 205 `SLH-DSA-SHA2`** and module-lattice **NIST FIPS 204 `ML-DSA-65`** (`+3,309` B signature), requiring an attacker to break both mathematical foundations simultaneously to forge a dual-verified receipt.
3. **Non-Destructive Detached Sidecars (`.pqp.json`):**
   Original files are never modified on disk, avoiding broken legacy file parsers or metadata stripping when media, CAD, legal, or source files are transferred across platforms.
4. **Causal Hash-Chained Epochs (`prev_chain_hash` $\to$ `chain_hash`):**
   Each sealed batch computes `chain_hash = SHA256(canonical_manifest || slh_dsa_sig)` and links to the prior epoch's `chain_hash`, creating a tamper-evident chronological ledger where deleting, inserting, or reordering prior batches invalidates downstream links.
5. **Compact ISO/IEC 18004 Paper QR Witness Sheets (`< 180` Bytes):**
   Renders a crisp offline vector SVG QR certificate binding the epoch index, Merkle root, signer public-key fingerprint, and `chain_hash` onto physical paper for air-gapped binders, lab notebooks, and legal archives.

---

## 4. Comparison With Existing Provenance & Timestamping Options

Characteristics below reflect typical public deployments and standard specifications; actual enterprise configurations vary by provider and policy.

| Option | Core Mechanism | Typical Practical Trade-Offs | PQP Vault (`PQP-1.0`) Approach |
| :--- | :--- | :--- | :--- |
| **RFC 3161 Time-Stamp Authorities** | Sends hashes over HTTP to a third-party TSA | Relies on live internet access, commercial TSA availability, and classical RSA/ECDSA root chains in most current deployments | Seals NIST FIPS 205 `SLH-DSA` + FIPS 204 `ML-DSA-65` receipts locally and offline at no per-stamp cost |
| **C2PA Content Credentials** | Embeds manifests inside media headers | Supported formats only; headers are frequently stripped when non-compliant editors or messaging platforms re-save files | Format-agnostic detached `.pqp.json` sidecars leave original artifact bytes untouched |
| **Sigstore / Rekor** | OIDC identity + public transparency log | Requires online OIDC login and publishes signing events to a public server unless self-hosting infrastructure | Zero account or network required; private filenames stay local while `chain_hash` remains optionally witnessable |
| **Stateful Hash Signatures (`LMS` / `XMSS`)** | Monotonic counter hash trees | Restoring a VM snapshot or syncing a software keyfile risks catastrophic one-time key state reuse outside dedicated HSMs | Uses **stateless** FIPS 205 `SLH-DSA`, remaining safe across standard encrypted `.pqpkey.json` backups |
| **OpenTimestamps / Blockchain** | Anchors `SHA-256` digests in public blocks | Block confirmation delays; proves hash existence at a block height without post-quantum signer attribution | Immediate offline post-quantum signer attribution; the 64-hex `chain_hash` can still be anchored to any public ledger |

---

## 5. Quick-Start Walkthrough (60 Seconds)

### A. Air-Gapped Browser Edition (`pqp_universal_app.html`) & Desktop GUI
1. **Launch & Self-Test:** Open `pqp_universal_app.html` (or launch **PQP Vault** from your OS Start Menu / Applications). In the HTML app, click **`Verify Built-In Self-Test`** in the top bar to run NIST FIPS 204 / RFC 9881 and FIPS 205 Known-Answer Tests offline.
2. **Create & Backup Your Post-Quantum Identity (Tab 3 — Keyring):**
   * Select your FIPS 205 parameter profile (`128f` for fast interactive signing, `128s` for smallest signatures, or `256s` for NIST Category-5 maximum security margin) and keep **`ML-DSA-65` Co-Signature** checked if desired.
   * Enter a strong passphrase (`>= 8` characters; `12+` recommended), click **`Generate New PQC Identity`**, and export both your encrypted private keyfile (**`.pqpkey.json`**, protected via 250,000-round `PBKDF2-HMAC-SHA256` + `AES-256-GCM`) and your shareable public verification bundle (**`.pub.json`**).
   * *Note:* Because PQP Vault has no cloud servers or telemetry, lost keyfile passphrases cannot be recovered.
3. **Stamp & Seal 1 to 5,000+ Files (Tab 1 — Stamp & Batch):**
   * Choose **Portable Standalone** (each `.pqp.json` embeds the root signature for single-file sharing) or **Ultra-Compact** (~320–640 B Merkle path per `.pqp.json` paired with a shared `.epoch.pqp.json` anchor).
   * Drag and drop your files into the dropzone, add an optional milestone note, and click **`Seal Merkle Root with FIPS 205 SLH-DSA`**.
   * Download the `.epoch.pqp.json` anchor, per-file `.pqp.json` receipts, and optional **Paper QR Witness Sheet**.
4. **Verify Any File orConfidential Hash Offline (Tab 2 — Verify):**
   * Drop a `.pqp.json` receipt and either drop the original untouched file **or** paste its 64-character hex `SHA-256` digest (allowing third-party verification of confidential medical, legal, or trade-secret files without exposing the file contents).
   * Optionally paste the signer's 64-hex `pub_key_sha256` fingerprint to enforce strict signer pinning, then click **`Run Cryptographic Verification`**.

### B. Headless Command-Line Automation (`pqp-cli`)
```bash
# 1. Generate an encrypted Category-5 SLH-DSA-SHA2-256s keyfile
pqp-cli keygen --param SLH-DSA-SHA2-256s --out ./my_signing_key.pqpkey.json --pub-out ./my_pubkey.pub.json

# 2. Seal a file or entire directory into a causal Merkle ledger
pqp-cli stamp ./evidence_folder --key ./my_signing_key.pqpkey.json --ledger ./pqp_ledger --mode portable --note "Release Milestone #1"

# 3. Verify a single artifact against its receipt with strict public-key pinning
pqp-cli verify --receipt ./pqp_ledger/receipts/report.pdf.pqp.json --file ./evidence_folder/report.pdf --pin-pubkey <64-hex-pubkey-sha256>

# 4. Audit an entire multi-epoch causal chain directory
pqp-cli audit-chain ./pqp_ledger
```

---

## 6. Cryptographic Profiles & External Time-Witnessing

| Profile | NIST Category | Public Key | Signature Size | Typical Use Case |
| :--- | :--- | :--- | :--- | :--- |
| **`SLH-DSA-SHA2-128f`** *(Default)* | Category 1 | `32 B` | `17,088 B` | Fast interactive signing in browsers and daily workflows |
| **`SLH-DSA-SHA2-128s`** | Category 1 | `32 B` | `7,856 B` | Compact portable single-file receipts |
| **`SLH-DSA-SHA2-256s`** | Category 5 | `64 B` | `29,792 B` | Long-horizon cold archives & master software release signing |
| **`+ ML-DSA-65` Co-Signer** | Category 3 | `+1,952 B` | `+3,309 B` | Dual-assumption lattice + hash defense-in-depth |

**Zero-Knowledge External Wall-Clock Witnessing:**
Local timestamps reflect the signing machine's clock unless corroborated externally. To establish an independent wall-clock upper bound without revealing private filenames or file contents, publish only the 64-character hexadecimal **`chain_hash`** immediately after sealing (for example, in a Git commit, DNSSEC `TXT` record, email to legal counsel, OpenTimestamps calendar, or dated physical binder).

---

## 7. Building From Source & Developer Packaging

For contributors compiling installers from source across Windows (`Inno Setup` / `PyInstaller`), Linux (`dpkg-deb` / `AppImage`), or macOS (`hdiutil` / `pkgbuild`), or running deterministic air-gapped HTML release ceremonies via `tools/build_airgapped_html.py`, see **[`README_BUILD_AND_DISTRIBUTE.md`](./README_BUILD_AND_DISTRIBUTE.md)**.

## License

Released under [`LICENSE.txt`](./LICENSE.txt).
