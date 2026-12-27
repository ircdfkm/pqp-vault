#!/usr/bin/env python3
"""
PQP Vault Enterprise & Personal Desktop / CLI Suite v1.1.0 (pqp_enterprise_desktop.py)
Byte-for-byte compatible with Edition A (pqp_universal_app.html) under specification PQP-1.0.

Installer-Enhanced Capabilities (Windows .exe, macOS .app/.dmg/.pkg, Linux .deb/.AppImage):
  - Windows High-DPI Per-Monitor V2 Scaling + PyInstaller `sys._MEIPASS` bundled icon & HTML lookup.
  - Native OS File-Association Double-Click Support: Double-clicking any `.pqp.json`, `.epoch.pqp.json`,
    or `.pqpkey.json` in Windows Explorer, macOS Finder (`::tk::mac::OpenDocument`), or Linux GNOME/KDE
    opens the Desktop GUI directly and auto-verifies sibling artifacts or prompts to unlock keyrings!
  - Launch with NO arguments -> Opens cross-platform Tabbed Desktop GUI + 6-Chapter Searchable Manual.
  - Launch via `pqp-cli` (or CLI subcommands) -> Headless CI/CD automation (`keygen`, `export-pub`,
    `stamp`, `verify`, `audit-chain`, `manual`, `--version`).
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import getpass
import hashlib
import hmac
import json
import os
import re
from pathlib import Path
import secrets
import struct
import sys
import threading
import time
import webbrowser
from typing import Any, Callable, Dict, List, Optional, Tuple

OFFICIAL_RELEASE_PUBKEY_FP = "c9da96dc5f768435a82a6c5e7bb48866f800109598e936c410448187dbfcbd29"
APP_VERSION = "1.1.0"

# --- Resolve Bundled Assets Across Source Checkout, PyInstaller Frozen Dir, and Linux /opt ---
def get_resource_path(rel_path: str) -> Path:
    candidates: List[Path] = []
    if getattr(sys, "frozen", False):
        if hasattr(sys, "_MEIPASS"):
            candidates.append(Path(getattr(sys, "_MEIPASS")) / rel_path)
        exe_dir = Path(sys.executable).resolve().parent
        candidates.append(exe_dir / rel_path)
        candidates.append(exe_dir / "_internal" / rel_path)
        # macOS .app/Contents/Resources fallback
        candidates.append(exe_dir.parent / "Resources" / rel_path)
    src_root = Path(__file__).resolve().parent.parent
    candidates.append(src_root / rel_path)
    candidates.append(Path("/opt/pqp-vault") / rel_path)
    candidates.append(Path("/usr/share/pqp-vault") / rel_path)
    for c in candidates:
        if c.exists():
            return c
    return candidates[0]


# --- AES-256-GCM + PBKDF2-SHA256 Keyfile Backend (supports `cryptography` or `pycryptodome`) ---
_AES_BACKEND = None
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _AES_BACKEND = "cryptography"
except ImportError:
    try:
        from Crypto.Cipher import AES as _PYCRYPTO_AES
        _AES_BACKEND = "pycryptodome"
    except ImportError:
        _AES_BACKEND = None

# Optional high-speed C/SIMD liboqs backend (enables native C SLH-DSA + FIPS 204 ML-DSA-65)
try:
    import oqs  # type: ignore
    _HAS_OQS = True
except Exception:
    oqs = None
    _HAS_OQS = False

PQP_CONTEXT = b"pqp-merkle-v1"

# NIST FIPS 205 Table 2 Parameter Sets: (n, h, d, hp, a, k, len1, len2, m, sig_bytes)
FIPS205_PARAMS: Dict[str, Tuple[int, int, int, int, int, int, int, int, int, int]] = {
    "SLH-DSA-SHA2-128s": (16, 63, 7, 9, 12, 14, 32, 3, 30, 7856),
    "SLH-DSA-SHA2-128f": (16, 66, 22, 3, 6, 33, 32, 3, 34, 17088),
    "SLH-DSA-SHA2-256s": (32, 64, 8, 8, 14, 22, 64, 3, 47, 29792),
}

OQS_SLH_NAMES: Dict[str, str] = {
    "SLH-DSA-SHA2-128s": "SLH_DSA_PURE_SHA2_128S",
    "SLH-DSA-SHA2-128f": "SLH_DSA_PURE_SHA2_128F",
    "SLH-DSA-SHA2-256s": "SLH_DSA_PURE_SHA2_256S",
}

CLI_SUBCOMMANDS = {"manual", "keygen", "export-pub", "stamp", "verify", "audit-chain"}


# ==============================================================================
# 1. EMBEDDED EXHAUSTIVE HELP & TECHNICAL REFERENCE MANUAL (GUI + CLI)
# ==============================================================================

PQP_MANUAL_CHAPTERS: List[Dict[str, str]] = [
    {
        "id": "overview",
        "title": "1. What PQP Vault Is & How It Solves SLH-DSA Bottlenecks",
        "body": """PQP Vault (Specification PQP-1.0) is a standalone, local-first post-quantum provenance, batch-integrity, and causal-ledger suite. Edition B (`PQP_Vault_Desktop` / `pqp-cli`) provides both a native cross-platform Desktop GUI and a headless corporate CI/CD CLI that interoperate byte-for-byte with Edition A (`pqp_universal_app.html`, bundled inside your installation).

WHY LEGACY SIGNATURES & TIMESTAMPS FACE QUANTUM OBSOLESCENCE
Conventional code-signing and RFC 3161 timestamping rely on RSA or elliptic-curve signatures (ECDSA / Ed25519). While SHA-256 digests retain strong collision and preimage security against quantum search, Shor's algorithm allows a sufficiently capable quantum computer to recover RSA/ECDSA private keys from public keys—permitting retroactive signature and timestamp forgery. Under NIST IR 8547, classical RSA/ECDSA signatures are scheduled for deprecation after 2030 and disallowance after 2035.

WHY FIPS 205 SLH-DSA IS CONSERVATIVE — AND HOW PQP-1.0 SOLVES ITS 5 CONSTRAINTS
NIST FIPS 205 SLH-DSA (Stateless Hash-Based Digital Signature Algorithm) relies strictly on cryptographic hash properties (SHA-256 / SHA-512) rather than algebraic ring or lattice assumptions, and unlike stateful hash schemes (LMS/XMSS), it is stateless—so file backups or VM snapshots do not risk catastrophic one-time state reuse.

Naive per-file SLH-DSA fails in legacy pipelines because signatures span 7,856 to 49,856 bytes and require millions of hash evaluations. PQP-1.0 resolves all five barriers structurally:
  1. RFC 6962 Binary Merkle Amortization (O(1/N) Size Compression): Every file in a batch is streamed in 1 MiB chunks into a domain-separated leaf `SHA256(0x00 || SHA256(file))` and paired upward via `SHA256(0x01 || Left || Right)` (promoting odd nodes without duplication). One SLH-DSA signature seals the single 32-byte Merkle root. Across 1,024 files, each file's inclusion path is 320 bytes and a 7,856-byte `128s` root signature amortizes to ~7.7 bytes/file (>99% reduction).
  2. Multi-Core Parallel Hashing + Dual-Tier Hybrid Speed: Edition B spreads FORS and XMSS tree construction across all CPU cores (or binds compiled C/AVX2 `liboqs` when installed) and supports optional sub-millisecond FIPS 204 `ML-DSA-65` co-signing for dual-assumption security.
  3. Detached Content-Addressed Sidecars (`.pqp.json`): Target files remain untouched bit-for-bit on disk. Double-clicking any `.pqp.json` receipt in Windows Explorer, macOS Finder, or Linux Files automatically launches PQP Vault Desktop and verifies the sibling file!
  4. Compact QR & Witness Commitment (<180 Bytes): Exploiting SLH-DSA's compact 32-byte public key (`128f`/`128s`) and `chain_hash = SHA256(canonical_manifest || slh_dsa_sig)`, external paper QR codes and public log witnesses require under 180 bytes.
  5. SCITT-Style Structural Pre-Filtering: Verifiers check exact parameter byte lengths, `chain_hash` consistency, and microsecond SHA-256 Merkle paths before running hypertree verification.""",
    },
    {
        "id": "compare",
        "title": "2. Benefits Over Comparable Provenance & Timestamping Options",
        "body": """How PQP Vault (`PQP-1.0`) compares against the six primary alternatives available:

1. LEGACY RFC 3161 TIME-STAMP AUTHORITIES (TSAs) & PUBLIC CAs
   - Current Limitation: Publicly trusted CAs and TSAs still issue classical RSA/ECDSA timestamp and code-signing certificates, require live internet access, and charge per-volume enterprise fees.
   - PQP-1.0 Advantage: Produces genuine NIST FIPS 205 SLH-DSA (+ optional FIPS 204 ML-DSA-65) signatures offline today at zero per-stamp cost, with optional 64-hex `chain_hash` external witnessing.

2. C2PA CONTENT CREDENTIALS
   - Current Limitation: Embeds manifests inside media/model headers; omits hash-only SLH-DSA; embedded headers are routinely stripped when non-compliant editors or messaging apps re-save files.
   - PQP-1.0 Advantage: Detached `.pqp.json` receipts work on any arbitrary file format, leave original bytes untouched, survive file transfers cleanly, and anchor root finality in conservative hash-only SLH-DSA.

3. SIGSTORE / REKOR TRANSPARENCY LOGS
   - Current Limitation: Requires online log connectivity (unless self-hosting an enterprise cluster) and publishes signing metadata publicly.
   - PQP-1.0 Advantage: Zero server infrastructure, air-gapped and private by default, with stateless hash-based SLH-DSA root signatures.

4. STATEFUL HASH SIGNATURES (LMS / HSS & XMSS — NIST SP 800-208)
   - Current Limitation: Per IETF RFC 10033, restoring a disk backup, cloning a VM, or syncing a software keyfile across devices risks reusing a one-time leaf index and compromising private-key security outside dedicated hardware HSMs.
   - PQP-1.0 Advantage: Uses STATELESS FIPS 205 SLH-DSA—safe across normal encrypted keyfile backups and multi-machine workflows—while Merkle batching achieves ~328 B/file total overhead at N = 1,024 files.

5. OPENTIMESTAMPS / BLOCKCHAIN NOTARY SERVICES
   - Current Limitation: 10–120+ minute block confirmation delay; proves hash existence without authenticated post-quantum signer identity.
   - PQP-1.0 Advantage: Establishes authenticated post-quantum authorship immediately offline, and its 64-hex `chain_hash` can still be submitted to OpenTimestamps or Git as a zero-knowledge public wall-clock witness.

6. ENTERPRISE PRIVATE PKI & HARDWARE HSM APPLIANCES
   - Current Limitation: High procurement cost; outside clients, courts, or consumers often lack compatible verifier software.
   - PQP-1.0 Advantage: Pairs installed Desktop & CI/CD CLI tools with a single-file browser verifier (`pqp_universal_app.html`) that any recipient can open with a double-click.""",
    },
    {
        "id": "howto",
        "title": "3. Step-by-Step User Guides (Desktop GUI, Explorer Double-Click & CLI)",
        "body": """GUIDE A: DESKTOP GUI & DOUBLE-CLICK VERIFICATION WORKFLOW
  1. Launch PQP Vault Desktop from your Windows Start Menu, macOS Applications folder, or Linux App Grid.
  2. Create or Load Key: In Panel 1, pick `SLH-DSA-SHA2-128f` (fast interactive) or `128s` (smallest signature), click `Generate New Keyfile`, set a strong passphrase (>= 8 chars, 12+ recommended), and save `my_identity.pqpkey.json`. Click `Export .pub.json` to share your public verification fingerprint.
  3. Batch-Stamp Files or Folders: In Panel 2, select `portable` (standalone per-file receipts) or `compact` (tiny ~350–650 B Merkle-path receipts + 1 master `.epoch.pqp.json`), enter an optional milestone note, and click `Stamp Folder...` or `Stamp Selected Files...`.
  4. Instant Double-Click Verification: Whenever `document.pdf` and `document.pdf.pqp.json` sit in the same folder, simply double-click `document.pdf.pqp.json` in Windows Explorer, macOS Finder, or Linux Files—PQP Vault opens and verifies both the Merkle path and SLH-DSA signature automatically!

GUIDE B: CORPORATE CI/CD, DEVOPS & SBOM RELEASE PIPELINE (`pqp-cli`)
  # 1. Provision an encrypted CI release key once (store passphrase in CI secret `PQP_PASS`):
  export PQP_PASS="your-high-entropy-vault-secret"
  pqp-cli keygen --param SLH-DSA-SHA2-128s --out ./keys/release.pqpkey.json --passphrase-env PQP_PASS
  pqp-cli export-pub --key ./keys/release.pqpkey.json --out ./keys/release.pub.json --passphrase-env PQP_PASS

  # 2. In each build/release job, batch-stamp all build artifacts in `compact` mode:
  pqp-cli stamp ./dist --key ./keys/release.pqpkey.json --ledger ./provenance_ledger \\
      --mode compact --note "Release v1.1.0" --passphrase-env PQP_PASS

  # 3. Verify an artifact (or confidential 64-hex SHA-256) and audit the entire causal ledger:
  pqp-cli verify --receipt ./provenance_ledger/receipts/app.exe.pqp.json \\
      --file ./dist/app.exe --epoch ./provenance_ledger/pqp_epoch_0001.epoch.pqp.json
  pqp-cli audit-chain ./provenance_ledger""",
    },
    {
        "id": "options",
        "title": "4. Complete Reference of Profiles, Packaging Modes & CLI Flags",
        "body": """CRYPTOGRAPHIC PARAMETER PROFILES (`--param`)
  • `SLH-DSA-SHA2-128f` (Default Interactive): NIST Category 1 | 32 B Public Key | 17,088 B Signature.
    Tuned for fast signing (~10–15x fewer hash evaluations than `128s`).
  • `SLH-DSA-SHA2-128s` (Compact Archival / CI): NIST Category 1 | 32 B Public Key | 7,856 B Signature.
    Smallest FIPS 205 signature size. Best for portable single-file receipts and background CI release jobs.
  • `SLH-DSA-SHA2-256s` (Maximum Category-5 Vault): NIST Category 5 | 64 B Public Key | 29,792 B Signature.
    256-bit security margin using SHA-256 + SHA-512 internals for multi-decade cold archives.
  • `--hybrid-mldsa` (Optional FIPS 204 `ML-DSA-65` Co-Signature): Adds +1,952 B public key and +3,309 B lattice co-signature when `liboqs-python` is installed.

RECEIPT PACKAGING MODES (`--mode`)
  • `portable` (Default): Embeds both the file's `O(log2 N)` Merkle sibling path AND the signed `epoch_anchor` inside each `<filename>.pqp.json` receipt (~11–35 KB). Self-contained single-file verification anywhere.
  • `compact`: Writes only the file's SHA-256 leaf metadata and Merkle sibling path into `<filename>.pqp.json` (~350–700 bytes), referencing `pqp_epoch_XXXX.epoch.pqp.json`.

CLI SUBCOMMANDS & FLAGS (`pqp-cli`)
  • `keygen`: `--param {128f,128s,256s}`, `--hybrid-mldsa`, `--out <path.pqpkey.json>`, `--passphrase-env <ENV>`
  • `export-pub`: `--key <path.pqpkey.json>`, `--out <path.pub.json>`, `--passphrase-env <ENV>`
  • `stamp`: `<targets...>`, `--key <path>`, `--ledger <dir>`, `--mode {portable,compact}`, `--note <text>`, `--workers <int>`, `--passphrase-env <ENV>`
  • `verify`: `--receipt <path.pqp.json>`, `--file <artifact_path>` OR `--sha256 <64-hex>`, `--epoch <epoch.pqp.json>`, `--pin-pubkey <64-hex>`
  • `audit-chain`: `<ledger_dir>`
  • `manual`: `--topic {all,overview,compare,howto,options,interop_schemas,witness_faq}`, `--search <query>`, `--export <out.md>`""",
    },
    {
        "id": "interop_schemas",
        "title": "5. PQP-1.0 File Schemas & Browser / Desktop Interoperability",
        "body": """All four JSON artifact types share exact cryptographic equivalence across Windows, macOS, Linux, and the bundled `pqp_universal_app.html` WebEdition:
  1. `*.pqpkey.json` (`PQP-ENCRYPTED-KEY-v1`): 250,000-round `PBKDF2-HMAC-SHA256` + `AES-256-GCM` private keyring.
  2. `*.pub.json` (`PQP-1.0-PUBKEY`): Shareable public verification bundle (`pub_key_sha256` fingerprint + raw hex).
  3. `*.epoch.pqp.json` (`PQP-EPOCH-ANCHOR-v1`): Deterministic canonical JSON manifest signed with FIPS 205 context `ASCII("pqp-merkle-v1")` + `chain_hash`.
  4. `*.pqp.json` (`PQP-FILE-RECEIPT-v1`): Detached per-file Merkle inclusion receipt.""",
    },
    {
        "id": "witness_faq",
        "title": "6. External Wall-Clock Witnessing, Threat Boundaries & Troubleshooting",
        "body": """ZERO-KNOWLEDGE EXTERNAL WALL-CLOCK WITNESSING
Publish only the 64-character hex `chain_hash` after sealing (to a Git commit, DNS `TXT` record, archived email to legal counsel, OpenTimestamps calendar, or printed Paper QR Witness binder via the `Open Web / QR App` button). Because `chain_hash` is a one-way SHA-256 digest over the manifest and SLH-DSA signature, publishing those 64 characters leaks zero filenames or confidential bytes while establishing an independent external time bound.

STAGE-0 ANTI-TAMPER BOOTSTRAP & INDUCTIVE UPDATE VERIFICATION
  • Defeating the Trojan Verifier Trap: Authenticate your very first Genesis copy of `pqp_universal_app.html` or desktop installer using your operating system's built-in SHA-256 tool (`Get-FileHash` on Windows, `shasum -a 256` on macOS, `sha256sum` on Linux) against the publisher's DNSSEC `TXT` record or printed Paper QR Witness before running it.
  • Inductive Upgrade Pinning: Once verified, use `Pin Publisher Key` in Panel 3 (or `pqp-cli verify --pin-official`) to verify future updates and installers offline against the embedded `OFFICIAL_RELEASE_PUBKEY_FP` before launching them.

OPERATIONAL SAFEGUARDS
  • Passphrase Irrecoverability: Lost `.pqpkey.json` passphrases cannot be reset or recovered.
  • Untouched Original Bytes: Opening a stamped PDF or photo and clicking "Save" can rewrite internal viewer metadata and invalidate SHA-256 byte identity as designed. Keep stamped originals untouched or inside `.zip` archives alongside their `.pqp.json` receipts.""",
    },
]


def format_manual_markdown(topic: str = "all", search_query: str = "") -> str:
    q = search_query.strip().lower()
    lines: List[str] = [
        f"# PQP Vault v{APP_VERSION} (`PQP-1.0`) — Complete User & Technical Reference Manual",
        "",
        "Applies to **Windows (`.exe` / `.msi`)**, **macOS (`.app` / `.dmg` / `.pkg`)**, **Linux (`.deb` / `.AppImage`)**, and **Web (`pqp_universal_app.html`)**.",
        "",
    ]
    matched_any = False
    for ch in PQP_MANUAL_CHAPTERS:
        if topic != "all" and ch["id"] != topic:
            continue
        if q and (q not in ch["title"].lower() and q not in ch["body"].lower()):
            continue
        matched_any = True
        lines.append(f"## {ch['title']}")
        lines.append("")
        if q:
            for p in ch["body"].split("\n\n"):
                if q in p.lower():
                    lines.append(p)
                    lines.append("")
        else:
            lines.append(ch["body"])
            lines.append("")
        lines.append("---")
        lines.append("")
    if not matched_any:
        return f"No manual sections matched topic='{topic}' / search='{search_query}'."
    return "\n".join(lines)


# ==============================================================================
# 2. BUILT-IN NIST FIPS 205 SLH-DSA-SHA2 ENGINE (MIDSTATE-CACHED & MULTI-THREADED)
# ==============================================================================

def _adrs_c(layer: int, tree: int, adrs_type: int, w5: int = 0, w6: int = 0, w7: int = 0) -> bytes:
    return struct.pack(">BQBIII", layer & 0xFF, tree & 0xFFFFFFFFFFFFFFFF, adrs_type & 0xFF, w5, w6, w7)


def _base_2b(data: bytes, b: int, out_len: int) -> List[int]:
    in_idx, bits, total, mask = 0, 0, 0, (1 << b) - 1
    out: List[int] = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | data[in_idx]
            in_idx += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


def _mgf1(seed: bytes, out_len: int, hash_ctor: Callable[[bytes], Any]) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < out_len:
        out.extend(hash_ctor(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:out_len])


class PureFIPS205SHA2:
    """Exact NIST FIPS 205 SLH-DSA-SHA2 implementation with SHA-block midstate precomputation."""

    def __init__(self, param_name: str, workers: int = 8) -> None:
        if param_name not in FIPS205_PARAMS:
            raise ValueError(f"Unsupported FIPS 205 parameter set: {param_name}")
        self.param_name = param_name
        (
            self.n, self.h, self.d, self.hp, self.a, self.k,
            self.len1, self.len2, self.m, self.sig_bytes
        ) = FIPS205_PARAMS[param_name]
        self.wots_len = self.len1 + self.len2
        self.workers = max(1, workers)

    def _make_hashers(self, pk_seed: bytes):
        n = self.n
        sha256_base = hashlib.sha256(pk_seed + b"\x00" * (64 - n))

        def prf_or_f(adrs22: bytes, msg: bytes) -> bytes:
            h = sha256_base.copy()
            h.update(adrs22)
            h.update(msg)
            return h.digest()[:n]

        if n == 16:
            def h_or_tl(adrs22: bytes, msg: bytes) -> bytes:
                h = sha256_base.copy()
                h.update(adrs22)
                h.update(msg)
                return h.digest()[:16]

            def prf_msg(sk_prf: bytes, opt_rand: bytes, m_prime: bytes) -> bytes:
                return hmac.new(sk_prf, opt_rand + m_prime, hashlib.sha256).digest()[:16]

            def h_msg(r_val: bytes, pk_root: bytes, m_prime: bytes) -> bytes:
                inner = hashlib.sha256(r_val + pk_seed + pk_root + m_prime).digest()
                return _mgf1(r_val + pk_seed + inner, self.m, hashlib.sha256)
        else:
            sha512_base = hashlib.sha512(pk_seed + b"\x00" * (128 - n))

            def h_or_tl(adrs22: bytes, msg: bytes) -> bytes:
                h = sha512_base.copy()
                h.update(adrs22)
                h.update(msg)
                return h.digest()[:n]

            def prf_msg(sk_prf: bytes, opt_rand: bytes, m_prime: bytes) -> bytes:
                return hmac.new(sk_prf, opt_rand + m_prime, hashlib.sha512).digest()[:n]

            def h_msg(r_val: bytes, pk_root: bytes, m_prime: bytes) -> bytes:
                inner = hashlib.sha512(r_val + pk_seed + pk_root + m_prime).digest()
                return _mgf1(r_val + pk_seed + inner, self.m, hashlib.sha512)

        return prf_or_f, h_or_tl, prf_msg, h_msg

    def _wots_msg_and_csum(self, msg_n: bytes) -> List[int]:
        msg = _base_2b(msg_n, 4, self.len1)
        csum = sum(15 - x for x in msg) << 4
        return msg + _base_2b(csum.to_bytes(2, "big"), 4, self.len2)

    def _wots_pk_gen(self, sk_seed: bytes, layer: int, tree: int, kp: int, prf_f, h_tl) -> bytes:
        parts: List[bytes] = []
        for i in range(self.wots_len):
            x = prf_f(_adrs_c(layer, tree, 5, kp, i, 0), sk_seed)
            for j in range(15):
                x = prf_f(_adrs_c(layer, tree, 0, kp, i, j), x)
            parts.append(x)
        return h_tl(_adrs_c(layer, tree, 1, kp, 0, 0), b"".join(parts))

    def _wots_sign(self, msg_n: bytes, sk_seed: bytes, layer: int, tree: int, kp: int, prf_f) -> bytes:
        digits = self._wots_msg_and_csum(msg_n)
        sig_parts: List[bytes] = []
        for i, steps in enumerate(digits):
            x = prf_f(_adrs_c(layer, tree, 5, kp, i, 0), sk_seed)
            for j in range(steps):
                x = prf_f(_adrs_c(layer, tree, 0, kp, i, j), x)
            sig_parts.append(x)
        return b"".join(sig_parts)

    def _wots_pk_from_sig(self, sig_bytes: bytes, msg_n: bytes, layer: int, tree: int, kp: int, prf_f, h_tl) -> bytes:
        digits = self._wots_msg_and_csum(msg_n)
        n = self.n
        parts: List[bytes] = []
        for i, start_val in enumerate(digits):
            x = sig_bytes[i * n : (i + 1) * n]
            for j in range(start_val, 15):
                x = prf_f(_adrs_c(layer, tree, 0, kp, i, j), x)
            parts.append(x)
        return h_tl(_adrs_c(layer, tree, 1, kp, 0, 0), b"".join(parts))

    def _xmss_build_full(
        self, sk_seed: bytes, layer: int, tree: int, prf_f, h_tl, pool: Optional[ThreadPoolExecutor] = None
    ) -> List[List[bytes]]:
        num_leaves = 1 << self.hp
        if pool is not None and num_leaves >= 16:
            leaves = list(
                pool.map(lambda kp: self._wots_pk_gen(sk_seed, layer, tree, kp, prf_f, h_tl), range(num_leaves))
            )
        else:
            leaves = [self._wots_pk_gen(sk_seed, layer, tree, kp, prf_f, h_tl) for kp in range(num_leaves)]

        levels = [leaves]
        curr = leaves
        for z in range(1, self.hp + 1):
            nxt = [
                h_tl(_adrs_c(layer, tree, 2, 0, z, idx), curr[2 * idx] + curr[2 * idx + 1])
                for idx in range(len(curr) // 2)
            ]
            levels.append(nxt)
            curr = nxt
        return levels

    def keygen(self) -> Tuple[bytes, bytes]:
        sk_seed, sk_prf, pk_seed = secrets.token_bytes(self.n), secrets.token_bytes(self.n), secrets.token_bytes(self.n)
        prf_f, h_tl, _, _ = self._make_hashers(pk_seed)
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            levels = self._xmss_build_full(sk_seed, self.d - 1, 0, prf_f, h_tl, pool=pool)
        pk_root = levels[-1][0]
        return pk_seed + pk_root, sk_seed + sk_prf + pk_seed + pk_root

    def sign(self, msg: bytes, sk: bytes, ctx: bytes = PQP_CONTEXT) -> bytes:
        if len(ctx) > 255:
            raise ValueError("Context string exceeds 255 bytes.")
        n = self.n
        sk_seed, sk_prf, pk_seed, pk_root = sk[:n], sk[n : 2 * n], sk[2 * n : 3 * n], sk[3 * n : 4 * n]
        prf_f, h_tl, prf_msg, h_msg = self._make_hashers(pk_seed)

        m_prime = bytes([0x00, len(ctx)]) + ctx + msg
        r_val = prf_msg(sk_prf, secrets.token_bytes(n), m_prime)
        digest = h_msg(r_val, pk_root, m_prime)

        ka_bytes = (self.k * self.a + 7) // 8
        tree_bytes = (self.h - self.hp + 7) // 8
        leaf_bytes = (self.hp + 7) // 8

        md = digest[:ka_bytes]
        idx_tree = int.from_bytes(digest[ka_bytes : ka_bytes + tree_bytes], "big") & ((1 << (self.h - self.hp)) - 1)
        idx_leaf = int.from_bytes(digest[ka_bytes + tree_bytes : ka_bytes + tree_bytes + leaf_bytes], "big") & (
            (1 << self.hp) - 1
        )

        fors_indices = _base_2b(md, self.a, self.k)
        leaves_per_fors = 1 << self.a

        def _build_one_fors(t_idx: int) -> Tuple[bytes, bytes]:
            s_val = fors_indices[t_idx]
            base_offset = t_idx * leaves_per_fors
            sk_s = prf_f(_adrs_c(0, idx_tree, 6, idx_leaf, 0, base_offset + s_val), sk_seed)
            curr_lvl = [
                prf_f(
                    _adrs_c(0, idx_tree, 3, idx_leaf, 0, base_offset + loc),
                    prf_f(_adrs_c(0, idx_tree, 6, idx_leaf, 0, base_offset + loc), sk_seed),
                )
                for loc in range(leaves_per_fors)
            ]
            auth_parts: List[bytes] = []
            idx_in_tree = s_val
            for z in range(1, self.a + 1):
                auth_parts.append(curr_lvl[idx_in_tree ^ 1])
                g_offset = t_idx * (1 << (self.a - z))
                curr_lvl = [
                    h_tl(_adrs_c(0, idx_tree, 3, idx_leaf, z, g_offset + p_i), curr_lvl[2 * p_i] + curr_lvl[2 * p_i + 1])
                    for p_i in range(len(curr_lvl) // 2)
                ]
                idx_in_tree >>= 1
            return sk_s + b"".join(auth_parts), curr_lvl[0]

        ht_schedule: List[Tuple[int, int, int]] = []
        t_cur, l_cur = idx_tree, idx_leaf
        for layer_j in range(self.d):
            ht_schedule.append((layer_j, t_cur, l_cur))
            l_cur = t_cur & ((1 << self.hp) - 1)
            t_cur >>= self.hp

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            fors_results = list(pool.map(_build_one_fors, range(self.k)))
            xmss_trees = list(
                pool.map(lambda item: self._xmss_build_full(sk_seed, item[0], item[1], prf_f, h_tl), ht_schedule)
            )

        sig_fors = b"".join(r[0] for r in fors_results)
        pk_curr = h_tl(_adrs_c(0, idx_tree, 4, idx_leaf, 0, 0), b"".join(r[1] for r in fors_results))

        ht_parts: List[bytes] = []
        for (layer_j, t_addr, l_idx), levels in zip(ht_schedule, xmss_trees):
            wots_sig = self._wots_sign(pk_curr, sk_seed, layer_j, t_addr, l_idx, prf_f)
            auth = b"".join(levels[z][(l_idx >> z) ^ 1] for z in range(self.hp))
            ht_parts.append(wots_sig + auth)
            pk_curr = levels[-1][0]

        return r_val + sig_fors + b"".join(ht_parts)

    def verify(self, sig: bytes, msg: bytes, pk: bytes, ctx: bytes = PQP_CONTEXT) -> bool:
        if len(sig) != self.sig_bytes or len(pk) != 2 * self.n or len(ctx) > 255:
            return False
        n = self.n
        pk_seed, pk_root = pk[:n], pk[n : 2 * n]
        prf_f, h_tl, _, h_msg = self._make_hashers(pk_seed)

        r_val, pos = sig[:n], n
        m_prime = bytes([0x00, len(ctx)]) + ctx + msg
        digest = h_msg(r_val, pk_root, m_prime)

        ka_bytes = (self.k * self.a + 7) // 8
        tree_bytes = (self.h - self.hp + 7) // 8
        leaf_bytes = (self.hp + 7) // 8

        md = digest[:ka_bytes]
        idx_tree = int.from_bytes(digest[ka_bytes : ka_bytes + tree_bytes], "big") & ((1 << (self.h - self.hp)) - 1)
        idx_leaf = int.from_bytes(digest[ka_bytes + tree_bytes : ka_bytes + tree_bytes + leaf_bytes], "big") & (
            (1 << self.hp) - 1
        )

        fors_indices = _base_2b(md, self.a, self.k)
        fors_roots: List[bytes] = []
        for t_idx, s_val in enumerate(fors_indices):
            sk_s = sig[pos : pos + n]
            pos += n
            g_idx = t_idx * (1 << self.a) + s_val
            node = prf_f(_adrs_c(0, idx_tree, 3, idx_leaf, 0, g_idx), sk_s)
            for z in range(1, self.a + 1):
                auth_z = sig[pos : pos + n]
                pos += n
                even_child = ((s_val >> (z - 1)) & 1) == 0
                g_idx >>= 1
                node = h_tl(_adrs_c(0, idx_tree, 3, idx_leaf, z, g_idx), (node + auth_z) if even_child else (auth_z + node))
            fors_roots.append(node)

        pk_curr = h_tl(_adrs_c(0, idx_tree, 4, idx_leaf, 0, 0), b"".join(fors_roots))

        wots_sig_len = self.wots_len * n
        t_cur, l_cur = idx_tree, idx_leaf
        for layer_j in range(self.d):
            w_sig = sig[pos : pos + wots_sig_len]
            pos += wots_sig_len
            node = self._wots_pk_from_sig(w_sig, pk_curr, layer_j, t_cur, l_cur, prf_f, h_tl)
            node_idx = l_cur
            for z in range(1, self.hp + 1):
                auth_z = sig[pos : pos + n]
                pos += n
                even_child = (node_idx & 1) == 0
                node_idx >>= 1
                node = h_tl(_adrs_c(layer_j, t_cur, 2, 0, z, node_idx), (node + auth_z) if even_child else (auth_z + node))
            pk_curr = node
            l_cur = t_cur & ((1 << self.hp) - 1)
            t_cur >>= self.hp

        return hmac.compare_digest(pk_curr, pk_root)


# ==============================================================================
# 3. UNIFIED PQC ADAPTER, STREAMING MERKLE TREE & AES-256-GCM KEYRING
# ==============================================================================

def pqc_keygen(param_set: str, include_mldsa: bool = False, workers: int = 8) -> Dict[str, Any]:
    n_expected = FIPS205_PARAMS[param_set][0]
    slh_pub, slh_sec = None, None
    if _HAS_OQS and param_set in OQS_SLH_NAMES:
        try:
            with oqs.Signature(OQS_SLH_NAMES[param_set]) as signer:
                cand_pub = signer.generate_keypair()
                cand_sec = signer.export_secret_key()
                if len(cand_pub) == 2 * n_expected and len(cand_sec) == 4 * n_expected:
                    slh_pub, slh_sec = cand_pub, cand_sec
        except Exception:
            slh_pub, slh_sec = None, None

    if slh_pub is None or slh_sec is None:
        slh_pub, slh_sec = PureFIPS205SHA2(param_set, workers=workers).keygen()

    mldsa_pub, mldsa_sec = None, None
    if include_mldsa and _HAS_OQS:
        with oqs.Signature("ML-DSA-65") as ml:
            mldsa_pub = ml.generate_keypair()
            mldsa_sec = ml.export_secret_key()

    return {
        "paramSet": param_set,
        "pubKeyFp": hashlib.sha256(slh_pub).hexdigest(),
        "slhPub": slh_pub,
        "slhSec": slh_sec,
        "mldsaPub": mldsa_pub,
        "mldsaSec": mldsa_sec,
    }


def pqc_sign(
    param_set: str, msg_bytes: bytes, slh_sec: bytes, mldsa_sec: Optional[bytes] = None, workers: int = 8
) -> Tuple[bytes, Optional[bytes]]:
    if _HAS_OQS and param_set in OQS_SLH_NAMES:
        with oqs.Signature(OQS_SLH_NAMES[param_set], slh_sec) as signer:
            if hasattr(signer, "sign_with_ctx_str"):
                slh_sig = signer.sign_with_ctx_str(msg_bytes, PQP_CONTEXT)
            else:
                slh_sig = PureFIPS205SHA2(param_set, workers=workers).sign(msg_bytes, slh_sec, PQP_CONTEXT)
    else:
        slh_sig = PureFIPS205SHA2(param_set, workers=workers).sign(msg_bytes, slh_sec, PQP_CONTEXT)

    mldsa_sig = None
    if mldsa_sec and _HAS_OQS:
        with oqs.Signature("ML-DSA-65", mldsa_sec) as ml:
            if hasattr(ml, "sign_with_ctx_str"):
                mldsa_sig = ml.sign_with_ctx_str(msg_bytes, PQP_CONTEXT)
    return slh_sig, mldsa_sig


def pqc_verify(
    param_set: str,
    msg_bytes: bytes,
    slh_sig: bytes,
    slh_pub: bytes,
    mldsa_sig: Optional[bytes] = None,
    mldsa_pub: Optional[bytes] = None,
) -> Tuple[bool, Optional[bool]]:
    if param_set not in FIPS205_PARAMS or len(slh_sig) != FIPS205_PARAMS[param_set][9]:
        return False, None

    if _HAS_OQS and param_set in OQS_SLH_NAMES:
        with oqs.Signature(OQS_SLH_NAMES[param_set]) as verifier:
            if hasattr(verifier, "verify_with_ctx_str"):
                slh_ok = verifier.verify_with_ctx_str(msg_bytes, slh_sig, slh_pub, PQP_CONTEXT)
            else:
                slh_ok = PureFIPS205SHA2(param_set).verify(slh_sig, msg_bytes, slh_pub, PQP_CONTEXT)
    else:
        slh_ok = PureFIPS205SHA2(param_set).verify(slh_sig, msg_bytes, slh_pub, PQP_CONTEXT)

    mldsa_ok: Optional[bool] = None
    if mldsa_sig and mldsa_pub and _HAS_OQS:
        with oqs.Signature("ML-DSA-65") as ml:
            if hasattr(ml, "verify_with_ctx_str"):
                mldsa_ok = ml.verify_with_ctx_str(msg_bytes, mldsa_sig, mldsa_pub, PQP_CONTEXT)
    return slh_ok, mldsa_ok


def stream_sha256_file(path: Path) -> bytes:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.digest()


def build_merkle_tree(file_digests: List[bytes]) -> Tuple[str, List[List[Dict[str, str]]]]:
    if not file_digests:
        raise ValueError("Merkle batch requires at least one file.")
    leaves = [hashlib.sha256(b"\x00" + d).digest() for d in file_digests]
    levels, curr = [leaves], leaves
    while len(curr) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(curr), 2):
            if i + 1 < len(curr):
                nxt.append(hashlib.sha256(b"\x01" + curr[i] + curr[i + 1]).digest())
            else:
                nxt.append(curr[i])
        levels.append(nxt)
        curr = nxt

    root_hex = curr[0].hex()
    proofs: List[List[Dict[str, str]]] = []
    for leaf_idx in range(len(leaves)):
        path: List[Dict[str, str]] = []
        idx = leaf_idx
        for lvl in range(len(levels) - 1):
            layer = levels[lvl]
            if idx % 2 == 0:
                if idx + 1 < len(layer):
                    path.append({"dir": "R", "hash": layer[idx + 1].hex()})
            else:
                path.append({"dir": "L", "hash": layer[idx - 1].hex()})
            idx //= 2
        proofs.append(path)
    return root_hex, proofs


def verify_merkle_path(file_sha256_hex: str, proof: List[Dict[str, str]], expected_root_hex: str) -> bool:
    curr = hashlib.sha256(b"\x00" + bytes.fromhex(file_sha256_hex)).digest()
    for step in proof:
        sib = bytes.fromhex(step["hash"])
        if step["dir"] == "R":
            curr = hashlib.sha256(b"\x01" + curr + sib).digest()
        elif step["dir"] == "L":
            curr = hashlib.sha256(b"\x01" + sib + curr).digest()
        else:
            return False
    return curr.hex() == expected_root_hex.lower()


def build_canonical_manifest_bytes(manifest: Dict[str, Any]) -> Tuple[Dict[str, Any], bytes]:
    ordered = {
        "alg": manifest["alg"],
        "epoch": int(manifest["epoch"]),
        "leaf_count": int(manifest["leaf_count"]),
        "merkle_root": manifest["merkle_root"].lower(),
        "mldsa_pub_hex": (manifest.get("mldsa_pub_hex") or "").lower(),
        "note": manifest.get("note") or "",
        "prev_chain_hash": manifest["prev_chain_hash"].lower(),
        "pub_key_hex": manifest["pub_key_hex"].lower(),
        "timestamp_utc": manifest["timestamp_utc"],
        "version": "PQP-1.0",
    }
    return ordered, json.dumps(ordered, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def save_encrypted_keyfile(identity: Dict[str, Any], passphrase: str, out_path: Path) -> None:
    if _AES_BACKEND is None:
        raise RuntimeError("Install `cryptography` (`pip install cryptography`) for AES-256-GCM keyfiles.")
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(12)
    aes_key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 250000, dklen=32)
    inner = {
        "paramSet": identity["paramSet"],
        "pubKeyFp": identity["pubKeyFp"],
        "slhPubB64": base64.b64encode(identity["slhPub"]).decode("ascii"),
        "slhSecB64": base64.b64encode(identity["slhSec"]).decode("ascii"),
        "mldsaPubB64": base64.b64encode(identity["mldsaPub"]).decode("ascii") if identity.get("mldsaPub") else None,
        "mldsaSecB64": base64.b64encode(identity["mldsaSec"]).decode("ascii") if identity.get("mldsaSec") else None,
    }
    pt = json.dumps(inner, separators=(",", ":")).encode("utf-8")
    if _AES_BACKEND == "cryptography":
        ct_and_tag = AESGCM(aes_key).encrypt(iv, pt, None)
    else:
        cipher = _PYCRYPTO_AES.new(aes_key, _PYCRYPTO_AES.MODE_GCM, nonce=iv, mac_len=16)
        ct, tag = cipher.encrypt_and_digest(pt)
        ct_and_tag = ct + tag
    envelope = {
        "format": "PQP-ENCRYPTED-KEY-v1",
        "kdf": "PBKDF2-SHA256-250000",
        "cipher": "AES-256-GCM",
        "param_set": identity["paramSet"],
        "pub_key_fp": identity["pubKeyFp"],
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "iv_b64": base64.b64encode(iv).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct_and_tag).decode("ascii"),
    }
    out_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")


def export_public_bundle(identity: Dict[str, Any], out_path: Path) -> Dict[str, Any]:
    bundle = {
        "version": "PQP-1.0-PUBKEY",
        "param_set": identity["paramSet"],
        "pub_key_sha256": identity["pubKeyFp"],
        "slh_dsa_pub_hex": identity["slhPub"].hex(),
        "mldsa65_pub_hex": identity["mldsaPub"].hex() if identity.get("mldsaPub") else "",
    }
    out_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return bundle


def load_encrypted_keyfile(key_path: Path, passphrase: str) -> Dict[str, Any]:
    if _AES_BACKEND is None:
        raise RuntimeError("Install `cryptography` (`pip install cryptography`) for AES-256-GCM keyfiles.")
    env = json.loads(key_path.read_text(encoding="utf-8"))
    salt, iv, ct_and_tag = base64.b64decode(env["salt_b64"]), base64.b64decode(env["iv_b64"]), base64.b64decode(env["ciphertext_b64"])
    aes_key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 250000, dklen=32)
    if _AES_BACKEND == "cryptography":
        pt = AESGCM(aes_key).decrypt(iv, ct_and_tag, None)
    else:
        cipher = _PYCRYPTO_AES.new(aes_key, _PYCRYPTO_AES.MODE_GCM, nonce=iv, mac_len=16)
        pt = cipher.decrypt_and_verify(ct_and_tag[:-16], ct_and_tag[-16:])
    raw = json.loads(pt.decode("utf-8"))
    return {
        "paramSet": raw["paramSet"],
        "pubKeyFp": raw["pubKeyFp"],
        "slhPub": base64.b64decode(raw["slhPubB64"]),
        "slhSec": base64.b64decode(raw["slhSecB64"]),
        "mldsaPub": base64.b64decode(raw["mldsaPubB64"]) if raw.get("mldsaPubB64") else None,
        "mldsaSec": base64.b64decode(raw["mldsaSecB64"]) if raw.get("mldsaSecB64") else None,
    }


# ==============================================================================
# 4. BATCH STAMPING, RECEIPT VERIFICATION & LEDGER CHAIN AUDIT
# ==============================================================================

def collect_target_files(targets: List[Path]) -> List[Path]:
    files: List[Path] = []
    for t in targets:
        if t.is_file() and not t.name.endswith((".pqp.json", ".pqp", ".pqpkey.json", ".pqpkey", ".pub.json")):
            files.append(t)
        elif t.is_dir():
            for p in sorted(t.rglob("*")):
                if p.is_file() and "__pycache__" not in p.parts and p.name != ".DS_Store" and not p.name.endswith((".pqp.json", ".pqp", ".pqpkey.json", ".pqpkey", ".pub.json", ".pyc")):
                    files.append(p)
    return files


def stamp_batch_to_ledger(
    targets: List[Path],
    identity: Dict[str, Any],
    ledger_dir: Path,
    mode: str = "portable",
    note: str = "",
    workers: int = 8,
) -> Dict[str, Any]:
    files = collect_target_files(targets)
    if not files:
        raise ValueError("No eligible target files found to stamp.")

    ledger_dir.mkdir(parents=True, exist_ok=True)
    receipts_dir = ledger_dir / "receipts"
    receipts_dir.mkdir(exist_ok=True)

    existing_epochs = sorted(ledger_dir.glob("pqp_epoch_*.epoch.pqp.json"))
    epoch_num, prev_hash = 1, "0" * 64
    if existing_epochs:
        last_ep = json.loads(existing_epochs[-1].read_text(encoding="utf-8"))
        epoch_num = int(last_ep["manifest"]["epoch"]) + 1
        prev_hash = last_ep["chain_hash"]

    with ThreadPoolExecutor(max_workers=workers) as pool:
        digests = list(pool.map(stream_sha256_file, files))

    root_hex, proofs = build_merkle_tree(digests)
    ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    raw_manifest = {
        "alg": identity["paramSet"],
        "epoch": epoch_num,
        "leaf_count": len(files),
        "merkle_root": root_hex,
        "mldsa_pub_hex": identity["mldsaPub"].hex() if identity.get("mldsaPub") else "",
        "note": note,
        "prev_chain_hash": prev_hash,
        "pub_key_hex": identity["slhPub"].hex(),
        "timestamp_utc": ts_utc,
        "version": "PQP-1.0",
    }
    ordered_manifest, canonical_bytes = build_canonical_manifest_bytes(raw_manifest)

    t0 = time.perf_counter()
    slh_sig, mldsa_sig = pqc_sign(
        identity["paramSet"], canonical_bytes, identity["slhSec"], identity.get("mldsaSec"), workers=workers
    )
    sign_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    chain_hash = hashlib.sha256(canonical_bytes + slh_sig).hexdigest()
    epoch_anchor = {
        "type": "PQP-EPOCH-ANCHOR-v1",
        "manifest": ordered_manifest,
        "pub_key_sha256": identity["pubKeyFp"],
        "slh_dsa_sig_b64": base64.b64encode(slh_sig).decode("ascii"),
        "mldsa65_sig_b64": base64.b64encode(mldsa_sig).decode("ascii") if mldsa_sig else "",
        "chain_hash": chain_hash,
        "leaves": [
            {
                "leaf_index": idx,
                "filename": f.name,
                "size_bytes": f.stat().st_size,
                "file_sha256": digests[idx].hex(),
            }
            for idx, f in enumerate(files)
        ],
    }
    epoch_file = ledger_dir / f"pqp_epoch_{epoch_num:04d}.epoch.pqp.json"
    epoch_file.write_text(json.dumps(epoch_anchor, indent=2), encoding="utf-8")

    embedded_anchor = {
        "manifest": ordered_manifest,
        "pub_key_sha256": identity["pubKeyFp"],
        "slh_dsa_sig_b64": epoch_anchor["slh_dsa_sig_b64"],
        "mldsa65_sig_b64": epoch_anchor["mldsa65_sig_b64"],
        "chain_hash": chain_hash,
    }

    seen_names: Dict[str, int] = {}
    for idx, f in enumerate(files):
        count = seen_names.get(f.name, 0)
        seen_names[f.name] = count + 1
        rec_filename = f"{f.name}.pqp.json" if count == 0 else f"{idx:04d}_{f.name}.pqp.json"
        rec: Dict[str, Any] = {
            "type": "PQP-FILE-RECEIPT-v1",
            "filename": f.name,
            "size_bytes": f.stat().st_size,
            "file_sha256": digests[idx].hex(),
            "leaf_index": idx,
            "merkle_proof": proofs[idx],
            "epoch_chain_hash": chain_hash,
        }
        if mode == "portable":
            rec["epoch_anchor"] = embedded_anchor
        (receipts_dir / rec_filename).write_text(json.dumps(rec, indent=2), encoding="utf-8")

    return {
        "epoch": epoch_num,
        "file_count": len(files),
        "merkle_root": root_hex,
        "chain_hash": chain_hash,
        "sign_ms": sign_ms,
        "sig_bytes": len(slh_sig),
        "amortized_bytes_per_file": round(len(slh_sig) / len(files), 2),
        "epoch_path": str(epoch_file),
        "receipts_dir": str(receipts_dir),
    }


def verify_receipt_and_artifact(
    receipt_path: Path,
    artifact_path: Optional[Path] = None,
    manual_sha256: str = "",
    separate_epoch_path: Optional[Path] = None,
    pinned_pub_fp: str = "",
) -> Dict[str, Any]:
    rec = json.loads(receipt_path.read_text(encoding="utf-8"))
    is_file_rec = rec.get("type") == "PQP-FILE-RECEIPT-v1"

    if rec.get("type") == "PQP-EPOCH-ANCHOR-v1":
        anchor = rec
    elif is_file_rec:
        if "epoch_anchor" in rec:
            anchor = rec["epoch_anchor"]
        elif separate_epoch_path and separate_epoch_path.exists():
            anchor = json.loads(separate_epoch_path.read_text(encoding="utf-8"))
        else:
            raise ValueError("Ultra-compact receipt requires selecting its shared `.epoch.pqp.json` file.")
    else:
        raise ValueError("Unrecognized receipt JSON format.")

    manifest = anchor["manifest"]
    _, canonical_bytes = build_canonical_manifest_bytes(manifest)
    slh_sig = base64.b64decode(anchor["slh_dsa_sig_b64"])
    slh_pub = bytes.fromhex(manifest["pub_key_hex"])

    calc_chain = hashlib.sha256(canonical_bytes + slh_sig).hexdigest()
    if calc_chain != anchor["chain_hash"].lower():
        raise ValueError("Tamper detected: chain_hash mismatch against manifest + SLH-DSA signature.")

    calc_pub_fp = hashlib.sha256(slh_pub).hexdigest()
    if pinned_pub_fp and pinned_pub_fp.strip().lower() != calc_pub_fp:
        raise ValueError(f"Signer public-key pin mismatch (expected {pinned_pub_fp.strip()}, got {calc_pub_fp}).")

    file_hex = ""
    if is_file_rec:
        if artifact_path and artifact_path.exists():
            file_hex = stream_sha256_file(artifact_path).hex()
        elif len(manual_sha256.strip()) == 64:
            file_hex = manual_sha256.strip().lower()
        else:
            raise ValueError("Provide an original target file or a 64-hex SHA-256 digest to verify a file receipt.")

        if file_hex != rec["file_sha256"].lower():
            raise ValueError("ARTIFACT MODIFIED: File SHA-256 does not match receipt leaf hash.")
        if not verify_merkle_path(file_hex, rec["merkle_proof"], manifest["merkle_root"]):
            raise ValueError("MERKLE PROOF INVALID: Leaf authentication path fails root check.")

    mldsa_sig = base64.b64decode(anchor["mldsa65_sig_b64"]) if anchor.get("mldsa65_sig_b64") else None
    mldsa_pub = bytes.fromhex(manifest["mldsa_pub_hex"]) if manifest.get("mldsa_pub_hex") else None
    mldsa_note = "not_present"
    if mldsa_sig and not _HAS_OQS:
        mldsa_note = "present_unverified_install_liboqs"

    t0 = time.perf_counter()
    slh_ok, mldsa_ok = pqc_verify(manifest["alg"], canonical_bytes, slh_sig, slh_pub, mldsa_sig, mldsa_pub)
    verify_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if not slh_ok:
        raise ValueError("FIPS 205 SLH-DSA signature verification FAILED.")
    if mldsa_ok is False:
        raise ValueError("FIPS 204 ML-DSA-65 co-signature verification FAILED.")
    if mldsa_ok is True:
        mldsa_note = "valid"

    return {
        "valid": True,
        "epoch": manifest["epoch"],
        "timestamp_utc": manifest["timestamp_utc"],
        "alg": manifest["alg"],
        "mldsa_status": mldsa_note,
        "merkle_root": manifest["merkle_root"],
        "leaf_count": manifest["leaf_count"],
        "chain_hash": anchor["chain_hash"],
        "pub_key_sha256": calc_pub_fp,
        "file_sha256": file_hex or None,
        "verify_ms": verify_ms,
    }


def audit_ledger_directory(ledger_dir: Path) -> int:
    epoch_files = sorted(ledger_dir.glob("pqp_epoch_*.epoch.pqp.json"))
    if not epoch_files:
        raise FileNotFoundError(f"No .epoch.pqp.json files found in {ledger_dir}")

    expected_prev = "0" * 64
    for idx, ep_path in enumerate(epoch_files, start=1):
        ep = json.loads(ep_path.read_text(encoding="utf-8"))
        m = ep["manifest"]
        if int(m["epoch"]) != idx or m["prev_chain_hash"].lower() != expected_prev:
            raise ValueError(f"Causal chain break at {ep_path.name} (epoch {m['epoch']})!")
        verify_receipt_and_artifact(ep_path)
        expected_prev = ep["chain_hash"].lower()
    return len(epoch_files)


# ==============================================================================
# 5. TABBED NATIVE TKINTER DESKTOP GUI + OS FILE-ASSOCIATION HANDLER
# ==============================================================================

def _enable_windows_hidpi() -> None:
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            try:
                import ctypes
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass


def launch_desktop_gui(initial_open_files: Optional[List[Path]] = None) -> None:
    _enable_windows_hidpi()
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk

    root = tk.Tk()
    root.title(f"PQP Vault Desktop v{APP_VERSION} — FIPS 205 SLH-DSA Merkle Provenance")
    root.geometry("1060x740")
    root.configure(bg="#0b1120")

    # Apply bundled window icon across Windows (.ico) and Linux/macOS (.png)
    try:
        ico_p = get_resource_path("assets/pqp_vault.ico")
        png_p = get_resource_path("assets/pqp_vault_256.png")
        if sys.platform == "win32" and ico_p.exists():
            root.iconbitmap(default=str(ico_p))
        elif png_p.exists():
            icon_img = tk.PhotoImage(file=str(png_p))
            root.iconphoto(True, icon_img)
            root._pqp_icon_ref = icon_img  # type: ignore
    except Exception:
        pass

    style = ttk.Style()
    style.theme_use("clam")
    style.configure("TFrame", background="#0b1120")
    style.configure("Card.TLabelframe", background="#111827", foreground="#38bdf8", padding=10)
    style.configure("Card.TLabelframe.Label", background="#111827", foreground="#38bdf8", font=("Segoe UI", 10, "bold"))
    style.configure("TLabel", background="#111827", foreground="#e2e8f0", font=("Segoe UI", 9))
    style.configure("Top.TLabel", background="#0b1120", foreground="#38bdf8", font=("Segoe UI", 13, "bold"))
    style.configure("Sub.TLabel", background="#0b1120", foreground="#94a3b8", font=("Segoe UI", 9))
    style.configure("TButton", font=("Segoe UI", 9, "bold"), padding=5)
    style.configure("Help.TButton", font=("Segoe UI", 9, "bold"), padding=(6, 3), foreground="#041322", background="#f59e0b")
    style.configure("TNotebook", background="#0b1120", borderwidth=0)
    style.configure("TNotebook.Tab", font=("Segoe UI", 10, "bold"), padding=(14, 7))

    state: Dict[str, Any] = {"identity": None}

    hdr = ttk.Frame(root, padding=(14, 10, 14, 4))
    hdr.pack(fill="x")
    backend_label = "liboqs C/SIMD + FIPS 205" if _HAS_OQS else "Built-in Multi-Core FIPS 205 SHA2"
    ttk.Label(hdr, text=f"PQP Vault Desktop v{APP_VERSION} — {backend_label}", style="Top.TLabel").pack(side="left")

    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=12, pady=8)

    tab_work = ttk.Frame(notebook, padding=8)
    tab_help = ttk.Frame(notebook, padding=8)
    notebook.add(tab_work, text=" 1. Provenance Workspace ")
    notebook.add(tab_help, text=" 2. Help & Reference Manual ")

    def open_help_chapter(chapter_idx: int) -> None:
        notebook.select(tab_help)
        chapter_list.selection_clear(0, "end")
        chapter_list.selection_set(chapter_idx)
        chapter_list.event_generate("<<ListboxSelect>>")

    def open_bundled_web_app() -> None:
        html_p = get_resource_path("web/pqp_universal_app.html")
        if html_p.exists():
            webbrowser.open(html_p.resolve().as_uri())
        else:
            messagebox.showwarning("Web Edition Not Found", f"Could not locate {html_p}")

    ttk.Button(hdr, text="? Help & Manual", style="Help.TButton", command=lambda: open_help_chapter(0)).pack(side="right", padx=(6, 0))
    ttk.Button(hdr, text="Open Air-Gapped Browser / QR App", command=open_bundled_web_app).pack(side="right")

    # --- TAB 1: WORKSPACE ---
    top_grid = ttk.Frame(tab_work)
    top_grid.pack(fill="x")
    top_grid.columnconfigure(0, weight=1)
    top_grid.columnconfigure(1, weight=1)

    p_key = ttk.LabelFrame(top_grid, text="1. Post-Quantum Signing Identity (.pqpkey.json)", style="Card.TLabelframe")
    p_key.grid(row=0, column=0, sticky="nsew", padx=(0, 6), pady=4)

    key_status_var = tk.StringVar(value="Active Key: None loaded")
    ttk.Label(p_key, textvariable=key_status_var, wraplength=440).pack(anchor="w", pady=(0, 6))

    prof_row = ttk.Frame(p_key)
    prof_row.pack(fill="x", pady=2)
    ttk.Label(prof_row, text="Profile:").pack(side="left")
    param_var = tk.StringVar(value="SLH-DSA-SHA2-128f")
    ttk.Combobox(prof_row, textvariable=param_var, values=list(FIPS205_PARAMS.keys()), state="readonly", width=22).pack(side="left", padx=6)
    hybrid_var = tk.BooleanVar(value=_HAS_OQS)
    chk_hyb = ttk.Checkbutton(prof_row, text="ML-DSA-65 Co-Sign", variable=hybrid_var)
    if not _HAS_OQS:
        chk_hyb.configure(state="disabled")
    chk_hyb.pack(side="left", padx=4)
    ttk.Button(prof_row, text="?", width=3, style="Help.TButton", command=lambda: open_help_chapter(3)).pack(side="right")

    key_btns = ttk.Frame(p_key)
    key_btns.pack(fill="x", pady=(8, 0))

    p_stamp = ttk.LabelFrame(top_grid, text="2. RFC 6962 Merkle Batch Stamping & Chaining", style="Card.TLabelframe")
    p_stamp.grid(row=0, column=1, sticky="nsew", padx=(6, 0), pady=4)

    mode_row = ttk.Frame(p_stamp)
    mode_row.pack(fill="x", pady=2)
    ttk.Label(mode_row, text="Packaging:").pack(side="left")
    mode_var = tk.StringVar(value="portable")
    ttk.Combobox(mode_row, textvariable=mode_var, values=["portable", "compact"], state="readonly", width=12).pack(side="left", padx=6)
    ttk.Label(mode_row, text="Threads:").pack(side="left", padx=(8, 2))
    workers_var = tk.IntVar(value=os.cpu_count() or 8)
    ttk.Spinbox(mode_row, from_=1, to=64, textvariable=workers_var, width=5).pack(side="left")
    ttk.Button(mode_row, text="?", width=3, style="Help.TButton", command=lambda: open_help_chapter(0)).pack(side="right")

    note_row = ttk.Frame(p_stamp)
    note_row.pack(fill="x", pady=4)
    ttk.Label(note_row, text="Epoch Note:").pack(side="left")
    note_var = tk.StringVar(value="")
    ttk.Entry(note_row, textvariable=note_var).pack(side="left", fill="x", expand=True, padx=6)

    stamp_btns = ttk.Frame(p_stamp)
    stamp_btns.pack(fill="x", pady=(6, 0))

    p_ver = ttk.LabelFrame(
        tab_work,
        text="3. Independent Receipt Verification (File or Confidential 64-Hex SHA-256) & Full Chain Audit",
        style="Card.TLabelframe",
    )
    p_ver.pack(fill="x", pady=6)

    ver_inputs = ttk.Frame(p_ver)
    ver_inputs.pack(fill="x", pady=2)
    ttk.Label(ver_inputs, text="Optional Confidential SHA-256:").pack(side="left")
    manual_sha_var = tk.StringVar(value="")
    ttk.Entry(ver_inputs, textvariable=manual_sha_var, width=34).pack(side="left", padx=6)
    ttk.Label(ver_inputs, text="Optional PubKey Pin:").pack(side="left", padx=(8, 2))
    pin_fp_var = tk.StringVar(value="")
    ttk.Entry(ver_inputs, textvariable=pin_fp_var, width=26).pack(side="left", padx=4)

    def _apply_official_pin() -> None:
        if re.fullmatch(r"[0-9a-f]{64}", OFFICIAL_RELEASE_PUBKEY_FP) and OFFICIAL_RELEASE_PUBKEY_FP != "0" * 64:
            pin_fp_var.set(OFFICIAL_RELEASE_PUBKEY_FP)
            log(f"Pinned embedded publisher release key: {OFFICIAL_RELEASE_PUBKEY_FP}")
        else:
            messagebox.showinfo("No Embedded Pin", "No custom publisher pin embedded in this build.")

    ttk.Button(ver_inputs, text="Pin Publisher Key", command=_apply_official_pin).pack(side="left", padx=3)
    ttk.Button(ver_inputs, text="?", width=3, style="Help.TButton", command=lambda: open_help_chapter(5)).pack(side="right")

    ver_btns = ttk.Frame(p_ver)
    ver_btns.pack(fill="x", pady=(6, 0))

    log_box = tk.Text(
        tab_work, bg="#111827", fg="#e2e8f0", insertbackground="#38bdf8",
        font=("Consolas", 9), height=16, wrap="word", relief="flat", padx=10, pady=8
    )
    log_box.pack(fill="both", expand=True, pady=(4, 0))

    def log(msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        log_box.insert("end", f"[{ts}] {msg}\n")
        log_box.see("end")

    def unlock_keyfile_interactive(kpath: Path) -> None:
        pw = simpledialog.askstring("Unlock Keyfile", f"Enter passphrase for {kpath.name}:", show="*")
        if not pw:
            return
        try:
            ident = load_encrypted_keyfile(kpath, pw)
            state["identity"] = ident
            hyb = " + ML-DSA-65" if ident.get("mldsaPub") else ""
            key_status_var.set(f"Active: {ident['paramSet']}{hyb} | PubKey SHA-256: {ident['pubKeyFp'][:28]}...")
            log(f"Unlocked keyfile {kpath.name} ({ident['paramSet']}{hyb}).")
        except Exception as exc:
            messagebox.showerror("Unlock Failed", str(exc))

    def verify_receipt_interactive(rec_path: Path) -> None:
        try:
            rec_obj = json.loads(rec_path.read_text(encoding="utf-8"))
        except Exception as exc:
            messagebox.showerror("Invalid JSON", f"Could not parse {rec_path.name}: {exc}")
            return

        art_path: Optional[Path] = None
        sep_epoch: Optional[Path] = None

        if rec_obj.get("type") == "PQP-FILE-RECEIPT-v1":
            if "epoch_anchor" not in rec_obj:
                # Auto-check parent/sibling directories for matching .epoch.pqp.json first
                cand_epochs = list(rec_path.parent.glob("*.epoch.pqp.json")) + list(rec_path.parent.parent.glob("*.epoch.pqp.json"))
                for ep_c in cand_epochs:
                    try:
                        ep_d = json.loads(ep_c.read_text(encoding="utf-8"))
                        if ep_d.get("chain_hash") == rec_obj.get("epoch_chain_hash"):
                            sep_epoch = ep_c
                            break
                    except Exception:
                        pass
                if sep_epoch is None:
                    ep_str = filedialog.askopenfilename(
                        title="Compact Receipt — Select Shared .epoch.pqp.json Anchor",
                        filetypes=[("Epoch Anchor", "*.epoch.pqp.json"), ("JSON", "*.json")],
                    )
                    if not ep_str:
                        return
                    sep_epoch = Path(ep_str)

            if len(manual_sha_var.get().strip()) != 64:
                # Auto-detect sibling original file next to `<filename>.pqp.json`!
                orig_name = rec_obj.get("filename", "")
                sibling_candidates = [
                    rec_path.parent / orig_name,
                    rec_path.parent.parent / orig_name,
                ]
                for ext_sfx in (".pqp.json", ".pqp"):
                    if rec_path.name.endswith(ext_sfx):
                        stripped = rec_path.name[: -len(ext_sfx)]
                        sibling_candidates.insert(0, rec_path.parent / stripped)
                        break
                for cand in sibling_candidates:
                    if orig_name and cand.is_file():
                        art_path = cand
                        log(f"Auto-matched sibling artifact: {cand}")
                        break
                if art_path is None:
                    art_str = filedialog.askopenfilename(
                        title=f"Select Original Untouched File ({orig_name or 'Artifact'}) to Verify"
                    )
                    if not art_str:
                        return
                    art_path = Path(art_str)

        try:
            res = verify_receipt_and_artifact(
                rec_path,
                artifact_path=art_path,
                manual_sha256=manual_sha_var.get(),
                separate_epoch_path=sep_epoch,
                pinned_pub_fp=pin_fp_var.get(),
            )
            log(
                f"AUTHENTIC POST-QUANTUM PROVENANCE VERIFIED in {res['verify_ms']} ms!\n"
                f"  • Receipt: {rec_path.name}\n"
                f"  • Epoch #{res['epoch']} @ {res['timestamp_utc']} | FIPS 205 {res['alg']}: VALID "
                f"(ML-DSA-65: {res['mldsa_status']})\n"
                f"  • Merkle Root ({res['leaf_count']} batch leaves): {res['merkle_root']}\n"
                f"  • Artifact SHA-256: {res['file_sha256'] or '(Master Epoch Root Verified)'}\n"
                f"  • Signer PubKey SHA-256: {res['pub_key_sha256']}"
            )
            messagebox.showinfo(
                "Verified Authentic",
                f"FIPS 205 Post-Quantum Provenance Verified ({res['verify_ms']} ms)!\n\n"
                f"Epoch #{res['epoch']} @ {res['timestamp_utc']}\n"
                f"Algorithm: {res['alg']}\n"
                f"Signer SHA-256: {res['pub_key_sha256'][:32]}...",
            )
        except Exception as exc:
            log(f"VERIFICATION FAILED ({rec_path.name}): {exc}")
            messagebox.showerror("Verification Failed", str(exc))

    def handle_external_open_paths(paths: List[Path]) -> None:
        notebook.select(tab_work)
        for p in paths:
            if not p.exists():
                continue
            if p.name.endswith((".pqpkey.json", ".pqpkey")):
                unlock_keyfile_interactive(p)
            elif p.name.endswith(".pub.json"):
                try:
                    pub_d = json.loads(p.read_text(encoding="utf-8"))
                    fp = pub_d.get("pub_key_sha256", "")
                    pin_fp_var.set(fp)
                    log(f"Pinned expected signer public-key SHA-256 from {p.name}: {fp}")
                except Exception as exc:
                    messagebox.showerror("Invalid Public Key File", str(exc))
            elif p.name.endswith((".pqp.json", ".pqp")):
                verify_receipt_interactive(p)

    # Register macOS Finder AppleEvent `odoc` double-click handler
    if sys.platform == "darwin":
        try:
            root.createcommand(
                "::tk::mac::OpenDocument",
                lambda *args: handle_external_open_paths([Path(a) for a in args]),
            )
        except Exception:
            pass

    def gui_gen_key() -> None:
        param = param_var.get()
        pw = simpledialog.askstring("Passphrase", f"Set encryption passphrase for {param} (>= 8 chars):", show="*")
        if not pw or len(pw) < 8:
            messagebox.showwarning("Passphrase", "Passphrase must be at least 8 characters.")
            return
        save_to = filedialog.asksaveasfilename(
            title="Save Encrypted Keyfile",
            defaultextension=".pqpkey.json",
            initialfile=f"pqp_identity_{param.lower()}.pqpkey.json",
        )
        if not save_to:
            return

        def _work() -> None:
            try:
                log(f"Generating {param} hypertree keypair across {workers_var.get()} threads...")
                ident = pqc_keygen(param, include_mldsa=bool(hybrid_var.get()), workers=int(workers_var.get()))
                save_encrypted_keyfile(ident, pw, Path(save_to))
                state["identity"] = ident
                hyb = " + ML-DSA-65" if ident.get("mldsaPub") else ""
                root.after(0, lambda: key_status_var.set(f"Active: {param}{hyb} | PubKey SHA-256: {ident['pubKeyFp'][:28]}..."))
                root.after(0, lambda: log(f"Saved encrypted keyfile -> {save_to}\nPubKey SHA-256: {ident['pubKeyFp']}"))
            except Exception as exc:
                root.after(0, lambda: messagebox.showerror("Keygen Error", str(exc)))

        threading.Thread(target=_work, daemon=True).start()

    def gui_load_key() -> None:
        path = filedialog.askopenfilename(title="Select .pqpkey.json", filetypes=[("PQP Keyfile", "*.json")])
        if path:
            unlock_keyfile_interactive(Path(path))

    def gui_export_pub() -> None:
        if not state["identity"]:
            messagebox.showwarning("No Active Key", "Generate or unlock a keyfile first.")
            return
        fp12 = state["identity"]["pubKeyFp"][:12]
        out = filedialog.asksaveasfilename(
            title="Export Public Verification Bundle (.pub.json)",
            defaultextension=".pub.json",
            initialfile=f"pqp_pubkey_{fp12}.pub.json",
        )
        if out:
            export_public_bundle(state["identity"], Path(out))
            log(f"Exported public verification bundle -> {out}")

    def _run_stamp_targets(targets: List[Path]) -> None:
        ledger = filedialog.askdirectory(title="Select Output Ledger / Cold Vault Folder")
        if not ledger:
            return
        mode, note, w_cnt = mode_var.get(), note_var.get().strip(), int(workers_var.get())

        def _work() -> None:
            try:
                log(f"Streaming 1 MiB SHA-256 & building RFC 6962 Merkle root ({mode} mode)...")
                res = stamp_batch_to_ledger(targets, state["identity"], Path(ledger), mode=mode, note=note, workers=w_cnt)
                root.after(
                    0,
                    lambda: log(
                        f"SEALED Epoch #{res['epoch']} across {res['file_count']} file(s) in {res['sign_ms']} ms!\n"
                        f"  • SLH-DSA Signature: {res['sig_bytes']:,} B -> {res['amortized_bytes_per_file']} B/file amortized\n"
                        f"  • Merkle Root:       {res['merkle_root']}\n"
                        f"  • Chain Hash (safe for public cross-witnessing): {res['chain_hash']}\n"
                        f"  • Master Epoch File: {res['epoch_path']}"
                    ),
                )
            except Exception as exc:
                root.after(0, lambda: messagebox.showerror("Stamping Error", str(exc)))

        threading.Thread(target=_work, daemon=True).start()

    def gui_stamp_folder() -> None:
        if not state["identity"]:
            messagebox.showwarning("No Active Key", "Generate or unlock a .pqpkey.json keyfile first.")
            return
        folder = filedialog.askdirectory(title="Select Folder to Recursively Batch-Stamp")
        if folder:
            _run_stamp_targets([Path(folder)])

    def gui_stamp_files() -> None:
        if not state["identity"]:
            messagebox.showwarning("No Active Key", "Generate or unlock a .pqpkey.json keyfile first.")
            return
        chosen = filedialog.askopenfilenames(title="Select 1 or More Files to Batch-Stamp")
        if chosen:
            _run_stamp_targets([Path(p) for p in chosen])

    def gui_verify_btn() -> None:
        rec_p = filedialog.askopenfilename(
            title="Select .pqp.json Receipt or .epoch.pqp.json Anchor",
            filetypes=[("PQP Receipt / Epoch", "*.json")],
        )
        if rec_p:
            verify_receipt_interactive(Path(rec_p))

    def gui_audit_chain() -> None:
        ledger = filedialog.askdirectory(title="Select Ledger Folder Containing pqp_epoch_*.epoch.pqp.json")
        if not ledger:
            return
        try:
            cnt = audit_ledger_directory(Path(ledger))
            log(f"CAUSAL LEDGER AUDIT PASSED: All {cnt} sequential epochs verified cleanly.")
            messagebox.showinfo("Chain Valid", f"Verified {cnt} hash-chained SLH-DSA epochs cleanly.")
        except Exception as exc:
            log(f"CHAIN AUDIT FAILED: {exc}")
            messagebox.showerror("Chain Audit Failed", str(exc))

    ttk.Button(key_btns, text="Generate New Keyfile...", command=gui_gen_key).pack(side="left", padx=(0, 6))
    ttk.Button(key_btns, text="Unlock Keyfile...", command=gui_load_key).pack(side="left", padx=4)
    ttk.Button(key_btns, text="Export .pub.json", command=gui_export_pub).pack(side="left", padx=4)

    ttk.Button(stamp_btns, text="Stamp Folder...", command=gui_stamp_folder).pack(side="left", padx=(0, 6))
    ttk.Button(stamp_btns, text="Stamp Selected Files...", command=gui_stamp_files).pack(side="left", padx=4)

    ttk.Button(ver_btns, text="Verify File or Receipt...", command=gui_verify_btn).pack(side="left", padx=(0, 8))
    ttk.Button(ver_btns, text="Audit Full Ledger Folder...", command=gui_audit_chain).pack(side="left", padx=4)
    ttk.Button(ver_btns, text="Compare vs. Other Tools (Manual Ch. 2)", command=lambda: open_help_chapter(1)).pack(side="right")

    # --- TAB 2: INTERACTIVE HELP & REFERENCE MANUAL ---
    help_top = ttk.Frame(tab_help)
    help_top.pack(fill="x", pady=(0, 8))
    ttk.Label(help_top, text="Search Manual:", background="#0b1120").pack(side="left", padx=(0, 6))
    search_var = tk.StringVar(value="")
    ttk.Entry(help_top, textvariable=search_var, width=42).pack(side="left", padx=4)
    hit_label_var = tk.StringVar(value="")
    ttk.Label(help_top, textvariable=hit_label_var, style="Sub.TLabel").pack(side="left", padx=10)

    help_pane = ttk.Frame(tab_help)
    help_pane.pack(fill="both", expand=True)

    chapter_list = tk.Listbox(
        help_pane, bg="#111827", fg="#e2e8f0", selectbackground="#0284c7", selectforeground="#ffffff",
        font=("Segoe UI", 10, "bold"), width=34, relief="flat", activestyle="none"
    )
    chapter_list.pack(side="left", fill="y", padx=(0, 8))
    for ch in PQP_MANUAL_CHAPTERS:
        chapter_list.insert("end", " " + ch["title"])
    chapter_list.insert("end", " [View Complete Combined Manual]")

    manual_scroll = ttk.Scrollbar(help_pane)
    manual_scroll.pack(side="right", fill="y")
    manual_text = tk.Text(
        help_pane, bg="#111827", fg="#e2e8f0", font=("Consolas", 10),
        wrap="word", relief="flat", padx=16, pady=14, yscrollcommand=manual_scroll.set
    )
    manual_text.pack(side="left", fill="both", expand=True)
    manual_scroll.configure(command=manual_text.yview)
    manual_text.tag_configure("h_title", foreground="#38bdf8", font=("Segoe UI", 12, "bold"))
    manual_text.tag_configure("hit", background="#f59e0b", foreground="#041322")

    def render_manual_view(selected_idx: int = 0, query: str = "") -> None:
        manual_text.configure(state="normal")
        manual_text.delete("1.0", "end")
        chapters_to_show = PQP_MANUAL_CHAPTERS if selected_idx >= len(PQP_MANUAL_CHAPTERS) else [PQP_MANUAL_CHAPTERS[selected_idx]]
        for ch in chapters_to_show:
            manual_text.insert("end", ch["title"] + "\n" + ("=" * len(ch["title"])) + "\n\n", "h_title")
            manual_text.insert("end", ch["body"] + "\n\n\n")
        hits, q = 0, query.strip()
        if q:
            start_pos = "1.0"
            while True:
                pos = manual_text.search(q, start_pos, stopindex="end", nocase=True)
                if not pos:
                    break
                end_pos = f"{pos}+{len(q)}c"
                manual_text.tag_add("hit", pos, end_pos)
                if hits == 0:
                    manual_text.see(pos)
                hits += 1
                start_pos = end_pos
            hit_label_var.set(f"{hits} match(es)")
        else:
            hit_label_var.set("")
        manual_text.configure(state="disabled")

    def on_chapter_select(_event: Any = None) -> None:
        sel = chapter_list.curselection()
        render_manual_view(int(sel[0]) if sel else 0, search_var.get())

    def on_search_change(*_args: Any) -> None:
        if search_var.get().strip():
            chapter_list.selection_clear(0, "end")
            chapter_list.selection_set(len(PQP_MANUAL_CHAPTERS))
            render_manual_view(len(PQP_MANUAL_CHAPTERS), search_var.get())
        else:
            on_chapter_select()

    def gui_export_manual() -> None:
        out = filedialog.asksaveasfilename(
            title="Export Complete Reference Manual (.md)",
            defaultextension=".md",
            initialfile="PQP_Vault_Reference_Manual.md",
        )
        if out:
            Path(out).write_text(format_manual_markdown(topic="all"), encoding="utf-8")
            log(f"Exported Markdown Reference Manual -> {out}")

    chapter_list.bind("<<ListboxSelect>>", on_chapter_select)
    search_var.trace_add("write", on_search_change)
    ttk.Button(help_top, text="Show All", command=lambda: search_var.set("")).pack(side="left", padx=4)
    ttk.Button(help_top, text="Export Manual (.md)...", command=gui_export_manual).pack(side="right")

    chapter_list.selection_set(0)
    render_manual_view(0)

    log(f"PQP Vault v{APP_VERSION} Ready. Double-click any .pqp.json receipt or .pqpkey.json keyfile to auto-open.")
    if initial_open_files:
        root.after(200, lambda: handle_external_open_paths(initial_open_files))

    root.mainloop()


# ==============================================================================
# 6. CORPORATE CI/CD CLI & OS FILE-ASSOCIATION DISPATCHER
# ==============================================================================

def cli_main(argv: Optional[List[str]] = None) -> None:
    args_list = list(sys.argv[1:] if argv is None else argv)

    # Filter macOS LaunchServices `-psn_0_...` process serial number argument if present
    args_list = [a for a in args_list if not a.startswith("-psn_")]

    if not args_list:
        launch_desktop_gui()
        return

    # If invoked via OS double-click file association (`PQP_Vault_Desktop.exe "C:\path\doc.pdf.pqp.json"`
    # or `--open <file>`), route directly into the Desktop GUI auto-open handler!
    if args_list[0] == "--open" and len(args_list) >= 2:
        launch_desktop_gui([Path(p) for p in args_list[1:]])
        return
    if args_list[0] not in CLI_SUBCOMMANDS and not args_list[0].startswith("-"):
        candidate_paths = [Path(p) for p in args_list if Path(p).exists()]
        if candidate_paths:
            launch_desktop_gui(candidate_paths)
            return

    ap = argparse.ArgumentParser(
        prog="pqp-cli",
        description=f"PQP Vault v{APP_VERSION} (PQP-1.0) — Post-Quantum Provenance CLI & Desktop Suite",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--version", action="version", version=f"PQP Vault v{APP_VERSION} (PQP-1.0 / FIPS 205)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    topic_ids = ["all"] + [ch["id"] for ch in PQP_MANUAL_CHAPTERS]
    p_man = sub.add_parser("manual", help="Read, search, or export the built-in PQP-1.0 Reference Manual")
    p_man.add_argument("--topic", choices=topic_ids, default="all")
    p_man.add_argument("--search", default="")
    p_man.add_argument("--export", type=Path, default=None)

    p_kg = sub.add_parser("keygen", help="Generate encrypted FIPS 205 SLH-DSA .pqpkey.json identity")
    p_kg.add_argument("--param", choices=list(FIPS205_PARAMS.keys()), default="SLH-DSA-SHA2-128f")
    p_kg.add_argument("--hybrid-mldsa", action="store_true")
    p_kg.add_argument("--out", type=Path, required=True)
    p_kg.add_argument("--passphrase-env", default="")

    p_pub = sub.add_parser("export-pub", help="Export public verification key (.pub.json) from .pqpkey.json")
    p_pub.add_argument("--key", type=Path, required=True)
    p_pub.add_argument("--out", type=Path, required=True)
    p_pub.add_argument("--passphrase-env", default="")

    p_st = sub.add_parser("stamp", help="Batch-hash files/folders into RFC 6962 Merkle tree & sign with SLH-DSA")
    p_st.add_argument("targets", nargs="+", type=Path)
    p_st.add_argument("--key", type=Path, required=True)
    p_st.add_argument("--ledger", type=Path, required=True)
    p_st.add_argument("--mode", choices=["portable", "compact"], default="portable")
    p_st.add_argument("--note", default="")
    p_st.add_argument("--workers", type=int, default=os.cpu_count() or 8)
    p_st.add_argument("--passphrase-env", default="")

    p_vf = sub.add_parser("verify", help="Verify a .pqp.json receipt against an artifact or 64-hex SHA-256")
    p_vf.add_argument("--receipt", type=Path, required=True)
    p_vf.add_argument("--file", type=Path, default=None)
    p_vf.add_argument("--sha256", default="")
    p_vf.add_argument("--epoch", type=Path, default=None)
    p_vf.add_argument("--pin-pubkey", default="")
    p_vf.add_argument("--pin-official", action="store_true", help="Pin embedded OFFICIAL_RELEASE_PUBKEY_FP")

    p_au = sub.add_parser("audit-chain", help="Verify monotonic SHA-256 causal links across all epochs in a folder")
    p_au.add_argument("ledger", type=Path)

    args = ap.parse_args(args_list)

    def _get_pw(env_name: str, prompt_text: str) -> str:
        if env_name and os.environ.get(env_name):
            return os.environ[env_name]
        return getpass.getpass(prompt_text)

    if args.cmd == "manual":
        rendered = format_manual_markdown(topic=args.topic, search_query=args.search)
        if args.export is not None:
            args.export.write_text(rendered, encoding="utf-8")
            print(json.dumps({"status": "manual_exported", "path": str(args.export)}, indent=2))
        else:
            print(rendered)
    elif args.cmd == "keygen":
        pw = _get_pw(args.passphrase_env, "Set keyfile passphrase (>= 8 chars): ")
        if len(pw) < 8:
            sys.exit("Error: Passphrase must be at least 8 characters.")
        ident = pqc_keygen(args.param, include_mldsa=args.hybrid_mldsa)
        save_encrypted_keyfile(ident, pw, args.out)
        print(json.dumps({"status": "created", "keyfile": str(args.out), "pub_key_sha256": ident["pubKeyFp"]}, indent=2))
    elif args.cmd == "export-pub":
        pw = _get_pw(args.passphrase_env, "Unlock keyfile passphrase: ")
        ident = load_encrypted_keyfile(args.key, pw)
        bundle = export_public_bundle(ident, args.out)
        print(json.dumps({"status": "exported", "pubfile": str(args.out), **bundle}, indent=2))
    elif args.cmd == "stamp":
        pw = _get_pw(args.passphrase_env, "Unlock keyfile passphrase: ")
        ident = load_encrypted_keyfile(args.key, pw)
        res = stamp_batch_to_ledger(
            args.targets, ident, args.ledger, mode=args.mode, note=args.note, workers=args.workers
        )
        print(json.dumps(res, indent=2))
    elif args.cmd == "verify":
        eff_pin = args.pin_pubkey
        if args.pin_official:
            if not re.fullmatch(r"[0-9a-f]{64}", OFFICIAL_RELEASE_PUBKEY_FP) or OFFICIAL_RELEASE_PUBKEY_FP == "0" * 64:
                sys.exit("Error: No embedded OFFICIAL_RELEASE_PUBKEY_FP configured in this build.")
            eff_pin = OFFICIAL_RELEASE_PUBKEY_FP
        res = verify_receipt_and_artifact(
            args.receipt, artifact_path=args.file, manual_sha256=args.sha256,
            separate_epoch_path=args.epoch, pinned_pub_fp=eff_pin
        )
        print(json.dumps(res, indent=2))
    elif args.cmd == "audit-chain":
        count = audit_ledger_directory(args.ledger)
        print(json.dumps({"status": "chain_valid", "verified_epochs": count}, indent=2))


if __name__ == "__main__":
    cli_main()
