#!/usr/bin/env python3
"""
build_airgapped_html.py — Deterministic Builder, Security Auditor & Category-5 SLH-DSA-SHA2-256s
Release Sealer for PQP Vault Air-Gapped Single-File Edition (`pqp_universal_app.html`).

What this standalone script automates in one deterministic pass:
  1. Normalizes line endings strictly to Unix LF (`\n`) with zero UTF-8 BOM for byte reproducibility.
  2. Injects / verifies a strict Browser-Engine Network Kill-Switch (`Content-Security-Policy`
     with `default-src 'none'; connect-src 'none'; form-action 'none'`).
  3. Injects / verifies `escapeHtml()` DOM sanitization on user-dropped filenames.
  4. Audits the entire HTML file to guarantee ZERO external `http://` or `https://` network URLs
     (allowing solely the W3C inline SVG XML namespace literal `http://www.w3.org/2000/svg`).
  5. Embeds your Master Release Key's 64-hex `pub_key_sha256` directly into `OFFICIAL_RELEASE_PUBKEY_FP`
     inside `pqp_universal_app.html` BEFORE hashing and signing, enabling 1-click inductive
     verification of future updates and installers.
  6. Seals `pqp_universal_app.html` (plus any optional `--extra-files` like `.exe`/`.dmg`/`.deb`
     installers) under a NIST Category-5 `SLH-DSA-SHA2-256s` RFC 6962 Binary Merkle Root.
  7. Outputs:
       - Hardened `pqp_universal_app.html`
       - Detached `pqp_universal_app.html.pqp.json` receipt & `pqp_epoch_XXXX.epoch.pqp.json`
       - Public verification key `master_release_signer.pub.json`
       - Ready-to-publish DNSSEC `TXT` witness record & Stage-0 OS checks (`RELEASE_WITNESS_AND_DNS.txt`)
       - Printable ISO/IEC 18004 Vector SVG Paper QR Witness Sheet (`RELEASE_QR_WITNESS.html`)
       - Reproducible byte-preserving `.zip` release bundle (protects HTML against CRLF corruption)
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import getpass
import hashlib
import hmac
import html
import json
import os
from pathlib import Path
import re
import secrets
import struct
import sys
import time
import zipfile
from typing import Any, Callable, Dict, List, Optional, Tuple

# --- AES-256-GCM Keyfile Backend (`cryptography` or `pycryptodome`) ---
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

try:
    import oqs  # type: ignore
    _HAS_OQS = True
except Exception:
    oqs = None
    _HAS_OQS = False

PQP_CONTEXT = b"pqp-merkle-v1"

STRICT_CSP_META = (
    '<meta http-equiv="Content-Security-Policy" content="'
    "default-src 'none'; script-src 'unsafe-inline' blob:; worker-src blob:; child-src blob:; "
    "style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; form-action 'none'; "
    "object-src 'none'; base-uri 'none';\" />"
)

ALLOWED_NAMESPACE_URLS = {"http://www.w3.org/2000/svg"}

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


# ==============================================================================
# 1. BUILT-IN NIST FIPS 205 SLH-DSA-SHA2 ENGINE (MULTI-CORE + MIDSTATE CACHED)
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
    """Exact NIST FIPS 205 SLH-DSA-SHA2 implementation matching Edition A & Edition B."""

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
        levels, curr = [leaves], leaves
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
        if len(sig) != self.sig_bytes or len(pk) != 2 * self.n:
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
# 2. BUILT-IN ISO/IEC 18004 QR CODE SVG GENERATOR (ZERO THIRD-PARTY QR DEPS)
# ==============================================================================

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]

_QR_VER_M = {
    1:  (16,  10, 1, 16, 0, 0,  []),
    2:  (28,  16, 1, 28, 0, 0,  [6, 18]),
    3:  (44,  26, 1, 44, 0, 0,  [6, 22]),
    4:  (64,  18, 2, 32, 0, 0,  [6, 26]),
    5:  (86,  24, 2, 43, 0, 0,  [6, 30]),
    6:  (108, 16, 4, 27, 0, 0,  [6, 34]),
    7:  (124, 18, 4, 31, 0, 0,  [6, 22, 38]),
    8:  (154, 22, 2, 38, 2, 39, [6, 24, 42]),
    9:  (182, 22, 3, 36, 2, 37, [6, 26, 46]),
    10: (216, 26, 4, 43, 1, 44, [6, 28, 50]),
    11: (254, 30, 1, 50, 4, 51, [6, 30, 54]),
    12: (290, 22, 6, 36, 2, 37, [6, 32, 58]),
}


def _gf_mul(a: int, b: int) -> int:
    return 0 if (a == 0 or b == 0) else _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_encode(data_bytes: List[int], nsym: int) -> List[int]:
    g = [1]
    for i in range(nsym):
        nxt = [0] * (len(g) + 1)
        root = _GF_EXP[i]
        for j, coeff in enumerate(g):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, root)
        g = nxt
    res = list(data_bytes) + [0] * nsym
    for i in range(len(data_bytes)):
        coef = res[i]
        if coef != 0:
            for j in range(1, len(g)):
                res[i + j] ^= _gf_mul(g[j], coef)
    return res[len(data_bytes):]


def render_qr_svg(text_utf8: str, module_px: int = 4, margin: int = 3) -> str:
    raw = text_utf8.encode("utf-8")
    ver = next((v for v in range(1, 13) if len(raw) + (2 if v <= 9 else 3) <= _QR_VER_M[v][0]), None)
    if ver is None:
        raise ValueError("QR witness payload exceeds Version 12-M capacity.")

    tot_data, ec_per_blk, g1_b, g1_k, g2_b, g2_k, aligns = _QR_VER_M[ver]
    bits: List[int] = []

    def push_bits(val: int, nbits: int) -> None:
        for i in range(nbits - 1, -1, -1):
            bits.append((val >> i) & 1)

    push_bits(0b0100, 4)
    push_bits(len(raw), 8 if ver <= 9 else 16)
    for b in raw:
        push_bits(b, 8)
    push_bits(0, min(4, tot_data * 8 - len(bits)))
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords = [int("".join(str(bit) for bit in bits[i : i + 8]), 2) for i in range(0, len(bits), 8)]
    pad_seq = [0xEC, 0x11]
    p_i = 0
    while len(codewords) < tot_data:
        codewords.append(pad_seq[p_i & 1])
        p_i += 1

    d_blocks, e_blocks, pos = [], [], 0
    for _ in range(g1_b):
        blk = codewords[pos : pos + g1_k]
        pos += g1_k
        d_blocks.append(blk)
        e_blocks.append(_rs_encode(blk, ec_per_blk))
    for _ in range(g2_b):
        blk = codewords[pos : pos + g2_k]
        pos += g2_k
        d_blocks.append(blk)
        e_blocks.append(_rs_encode(blk, ec_per_blk))

    interleaved = [blk[i] for i in range(max(g1_k, g2_k)) for blk in d_blocks if i < len(blk)]
    interleaved.extend(eblk[i] for i in range(ec_per_blk) for eblk in e_blocks)

    stream_bits = [(cw >> i) & 1 for cw in interleaved for i in range(7, -1, -1)]
    if 2 <= ver <= 6:
        stream_bits.extend([0] * 7)

    size = 17 + 4 * ver
    mat = [[0] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, dark: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            mat[r][c] = 1 if dark else 0
            is_func[r][c] = True

    for tr, tc in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                in7 = (0 <= dr <= 6 and 0 <= dc <= 6)
                ring = in7 and (dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4))
                set_func(tr + dr, tc + dc, ring)

    for i in range(8, size - 8):
        set_func(6, i, i % 2 == 0)
        set_func(i, 6, i % 2 == 0)

    for ar in aligns:
        for ac in aligns:
            if (ar < 9 and ac < 9) or (ar < 9 and ac > size - 10) or (ar > size - 10 and ac < 9):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    set_func(ar + dr, ac + dc, max(abs(dr), abs(dc)) in (0, 2))

    for i in range(9):
        if i != 6:
            set_func(8, i, False)
            set_func(i, 8, False)
    for i in range(8):
        set_func(8, size - 1 - i, False)
        set_func(size - 1 - i, 8, False)
    set_func(size - 8, 8, True)

    if ver >= 7:
        rem_v = ver
        for _ in range(12):
            rem_v = (rem_v << 1) ^ (0x1F25 if ((rem_v >> 11) & 1) else 0)
        v_bits = (ver << 12) | rem_v
        for i in range(18):
            bit = ((v_bits >> i) & 1) == 1
            r, c = i // 3, size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    bit_idx, up, col = 0, True, size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    b_val = stream_bits[bit_idx] if bit_idx < len(stream_bits) else 0
                    bit_idx += 1
                    if (r + c) % 2 == 0:
                        b_val ^= 1
                    mat[r][c] = b_val
        up = not up
        col -= 2

    fmt_bits = 0x5412  # Level M (00) + Mask 0 (000)
    for i in range(6):
        set_func(8, i, ((fmt_bits >> (14 - i)) & 1) == 1)
    set_func(8, 7, ((fmt_bits >> 8) & 1) == 1)
    set_func(8, 8, ((fmt_bits >> 7) & 1) == 1)
    set_func(7, 8, ((fmt_bits >> 6) & 1) == 1)
    for i in range(6):
        set_func(5 - i, 8, ((fmt_bits >> (5 - i)) & 1) == 1)
    for i in range(7):
        set_func(size - 1 - i, 8, ((fmt_bits >> (14 - i)) & 1) == 1)
    for i in range(8):
        set_func(8, size - 8 + i, ((fmt_bits >> (7 - i)) & 1) == 1)

    dim = (size + 2 * margin) * module_px
    paths = [
        f"M{(c + margin) * module_px},{(r + margin) * module_px}h{module_px}v{module_px}h-{module_px}z"
        for r in range(size)
        for c in range(size)
        if mat[r][c] == 1
    ]
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{dim}" height="{dim}" viewBox="0 0 {dim} {dim}">'
        f'<rect width="100%" height="100%" fill="#ffffff"/><path d="{"".join(paths)}" fill="#000000"/></svg>'
    )


# ==============================================================================
# 3. KEYFILE ENCRYPTION, DETERMINISTIC HTML HARDENER & REPRODUCIBLE ZIP BUILDER
# ==============================================================================

def generate_master_key(param_set: str, include_mldsa: bool = False, workers: int = 8) -> Dict[str, Any]:
    n_expected = FIPS205_PARAMS[param_set][0]
    slh_pub, slh_sec = None, None
    if _HAS_OQS and param_set in OQS_SLH_NAMES:
        try:
            with oqs.Signature(OQS_SLH_NAMES[param_set]) as s:
                cp, cs = s.generate_keypair(), s.export_secret_key()
                if len(cp) == 2 * n_expected and len(cs) == 4 * n_expected:
                    slh_pub, slh_sec = cp, cs
        except Exception:
            slh_pub, slh_sec = None, None
    if slh_pub is None or slh_sec is None:
        slh_pub, slh_sec = PureFIPS205SHA2(param_set, workers=workers).keygen()

    mldsa_pub, mldsa_sec = None, None
    if include_mldsa and _HAS_OQS:
        with oqs.Signature("ML-DSA-65") as ml:
            mldsa_pub, mldsa_sec = ml.generate_keypair(), ml.export_secret_key()

    return {
        "paramSet": param_set,
        "pubKeyFp": hashlib.sha256(slh_pub).hexdigest(),
        "slhPub": slh_pub,
        "slhSec": slh_sec,
        "mldsaPub": mldsa_pub,
        "mldsaSec": mldsa_sec,
    }


def save_keyfile(identity: Dict[str, Any], passphrase: str, out_path: Path) -> None:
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
    out_path.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8", newline="\n")


def load_keyfile(key_path: Path, passphrase: str) -> Dict[str, Any]:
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


def harden_and_pin_html(raw_html_text: str, pubkey_fp_hex: str) -> bytes:
    """
    Deterministically normalizes, hardens, audits, and pins `pqp_universal_app.html`:
      1. Strips UTF-8 BOM & normalizes CRLF/CR -> Unix LF (`\n`).
      2. Injects or normalizes strict Content-Security-Policy (`connect-src 'none'`).
      3. Injects or verifies `escapeHtml()` filename sanitization in `renderStagedTable()`.
      4. Embeds `OFFICIAL_RELEASE_PUBKEY_FP = "<64-hex>"` prior to hashing/signing.
      5. Fails closed if any external `http://` or `https://` network URL exists.
    """
    if not re.fullmatch(r"[0-9a-f]{64}", pubkey_fp_hex.lower()):
        raise ValueError(f"Invalid 64-hex public key fingerprint: {pubkey_fp_hex}")

    txt = raw_html_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")

    # 1. Enforce strict Content-Security-Policy meta tag in <head>
    if 'http-equiv="Content-Security-Policy"' in txt:
        txt = re.sub(
            r'<meta\s+http-equiv="Content-Security-Policy"[^>]*>',
            STRICT_CSP_META,
            txt,
            count=1,
            flags=re.IGNORECASE,
        )
    else:
        txt = txt.replace('<meta charset="utf-8" />', f'<meta charset="utf-8" />\n{STRICT_CSP_META}', 1)

    # 2. Enforce escapeHtml() filename rendering
    if "function escapeHtml(" not in txt:
        helper_js = (
            'function escapeHtml(s) {\n'
            '  return String(s).replace(/[&<>"\']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", \'"\': "&quot;", "\'": "&#39;" }[c]));\n'
            '}\n'
        )
        txt = txt.replace("function renderStagedTable()", helper_js + "\nfunction renderStagedTable()", 1)
    txt = txt.replace("<td>${f.name}</td>", "<td>${escapeHtml(f.name)}</td>")

    # 3. Embed publisher's 64-hex Master Release Key SHA-256 Pin
    pin_line = f'const OFFICIAL_RELEASE_PUBKEY_FP = "{pubkey_fp_hex.lower()}";'
    if "OFFICIAL_RELEASE_PUBKEY_FP" in txt:
        txt = re.sub(r'const\s+OFFICIAL_RELEASE_PUBKEY_FP\s*=\s*"[^"]*";', pin_line, txt, count=1)
    else:
        txt = txt.replace('"use strict";', f'"use strict";\n\n{pin_line}', 1)

    # 4. Zero-Network Static URL Audit
    found_urls = set(re.findall(r"https?://[^\s\"'<>`)]+", txt))
    forbidden_urls = sorted(found_urls - ALLOWED_NAMESPACE_URLS)
    if forbidden_urls:
        raise RuntimeError(
            f"SECURITY AUDIT FAILED: External network URLs detected in air-gapped HTML: {forbidden_urls}"
        )

    if not txt.endswith("\n"):
        txt += "\n"
    return txt.encode("utf-8")




def pin_desktop_python_source(py_path: Path, pubkey_fp_hex: str) -> None:
    """Pins `OFFICIAL_RELEASE_PUBKEY_FP` inside `src/pqp_enterprise_desktop.py` with LF normalization."""
    if not re.fullmatch(r"[0-9a-f]{64}", pubkey_fp_hex.lower()):
        raise ValueError(f"Invalid 64-hex public key fingerprint: {pubkey_fp_hex}")
    src = py_path.read_text(encoding="utf-8").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    target_line = f'OFFICIAL_RELEASE_PUBKEY_FP = "{pubkey_fp_hex.lower()}"'
    if "OFFICIAL_RELEASE_PUBKEY_FP" in src:
        src = re.sub(r'^OFFICIAL_RELEASE_PUBKEY_FP\s*=\s*"[^"]*"', target_line, src, count=1, flags=re.MULTILINE)
    else:
        src = src.replace('APP_VERSION = "', target_line + '\nAPP_VERSION = "', 1)
    if not src.endswith("\n"):
        src += "\n"
    py_path.write_bytes(src.encode("utf-8"))


def build_merkle_tree(file_digests: List[bytes]) -> Tuple[str, List[List[Dict[str, str]]]]:
    leaves = [hashlib.sha256(b"\x00" + d).digest() for d in file_digests]
    levels, curr = [leaves], leaves
    while len(curr) > 1:
        nxt = [
            hashlib.sha256(b"\x01" + curr[i] + curr[i + 1]).digest() if (i + 1 < len(curr)) else curr[i]
            for i in range(0, len(curr), 2)
        ]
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


def write_deterministic_zip(zip_path: Path, files_map: List[Tuple[str, Path]]) -> str:
    """Writes a reproducible, byte-preserving ZIP archive with fixed UTC timestamps & 0644 permissions."""
    fixed_dt = (2026, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, src_path in sorted(files_map, key=lambda item: item[0]):
            data = src_path.read_bytes()
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=fixed_dt)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            perm = 0o755 if src_path.suffix in (".py", ".sh", ".ps1") else 0o644
            zinfo.external_attr = (perm & 0xFFFF) << 16
            zf.writestr(zinfo, data)
    return hashlib.sha256(zip_path.read_bytes()).hexdigest()


def run_build_and_seal(args: argparse.Namespace) -> Dict[str, Any]:
    def _get_pw(prompt_msg: str) -> str:
        if args.passphrase_env and os.environ.get(args.passphrase_env):
            return os.environ[args.passphrase_env]
        return getpass.getpass(prompt_msg)

    identity: Optional[Dict[str, Any]] = None
    if args.pin_only_fp:
        pub_fp = args.pin_only_fp.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", pub_fp):
            sys.exit("Error: `--pin-only-fp` must be an exact 64-character hexadecimal SHA-256 string.")
    else:
        if args.generate_key:
            if not args.key:
                sys.exit("Error: `--key <path.pqpkey.json>` is required when `--generate-key` is set.")
            pw = _get_pw(f"Set passphrase for new {args.param} Master Release Key (>= 8 chars): ")
            if len(pw) < 8:
                sys.exit("Error: Passphrase must be at least 8 characters.")
            print(f"[1/5] Generating NIST {args.param} Master Release Key across {args.workers} threads...")
            identity = generate_master_key(args.param, include_mldsa=args.hybrid_mldsa, workers=args.workers)
            args.key.parent.mkdir(parents=True, exist_ok=True)
            save_keyfile(identity, pw, args.key)
            print(f"      Saved encrypted Master Release Key -> {args.key}")
        else:
            if not args.key or not args.key.exists():
                sys.exit("Error: Provide `--key <master.pqpkey.json>`, `--generate-key`, or `--pin-only-fp <64-hex>`.")
            pw = _get_pw(f"Unlock Master Release Key ({args.key.name}): ")
            identity = load_keyfile(args.key, pw)
        pub_fp = identity["pubKeyFp"]

    print(f"[2/5] Hardening, CSP-auditing & pinning {args.input} with PubKey SHA-256: {pub_fp[:24]}...")
    raw_html = args.input.read_text(encoding="utf-8")
    hardened_bytes = harden_and_pin_html(raw_html, pub_fp)
    html_sha256 = hashlib.sha256(hardened_bytes).hexdigest()

    if args.html_out:
        args.html_out.parent.mkdir(parents=True, exist_ok=True)
        args.html_out.write_bytes(hardened_bytes)

    if args.pin_desktop_py:
        if not args.pin_desktop_py.exists():
            sys.exit(f"Error: `--pin-desktop-py` target not found: {args.pin_desktop_py}")
        pin_desktop_python_source(args.pin_desktop_py, pub_fp)
        print(f"      Pinned OFFICIAL_RELEASE_PUBKEY_FP inside -> {args.pin_desktop_py}")

    if args.prepare_only or args.pin_only_fp:
        out_target = str(args.html_out) if args.html_out else "(verified in memory)"
        if identity is not None and args.out_dir:
            args.out_dir.mkdir(parents=True, exist_ok=True)
            pub_bundle_path = args.out_dir / "master_release_signer.pub.json"
            pub_bundle = {
                "version": "PQP-1.0-PUBKEY",
                "param_set": identity["paramSet"],
                "pub_key_sha256": pub_fp,
                "slh_dsa_pub_hex": identity["slhPub"].hex(),
                "mldsa65_pub_hex": identity["mldsaPub"].hex() if identity.get("mldsaPub") else "",
            }
            pub_bundle_path.write_text(json.dumps(pub_bundle, indent=2) + "\n", encoding="utf-8", newline="\n")
        prep_summary = {
            "status": "prepared_and_pinned",
            "pub_key_sha256": pub_fp,
            "html_out": out_target,
            "html_bytes": len(hardened_bytes),
            "html_sha256": html_sha256,
            "pinned_desktop_py": str(args.pin_desktop_py) if args.pin_desktop_py else None,
        }
        print(json.dumps(prep_summary, indent=2))
        return prep_summary

    assert identity is not None
    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.skip_copy_html:
        out_html = args.input
        out_html.write_bytes(hardened_bytes)
    else:
        out_html = out_dir / "pqp_universal_app.html"
        out_html.write_bytes(hardened_bytes)

    pub_bundle_path = out_dir / "master_release_signer.pub.json"
    excluded_Generated = {
        out_html.resolve(),
        pub_bundle_path.resolve(),
        (out_dir / "RELEASE_WITNESS_AND_DNS.txt").resolve(),
        (out_dir / "RELEASE_QR_WITNESS.html").resolve(),
        (args.key.resolve() if args.key and args.key.exists() else Path("/nonexistent")),
    }

    batch_files: List[Path] = [out_html]
    seen_resolved = {out_html.resolve()}
    for extra in args.extra_files:
        ep = Path(extra)
        if ep.is_file():
            rp_res = ep.resolve()
            if (
                rp_res not in excluded_Generated
                and rp_res not in seen_resolved
                and not ep.name.endswith((".pqp.json", ".pqpkey.json", ".pub.json", ".pyc"))
            ):
                batch_files.append(ep)
                seen_resolved.add(rp_res)
        elif ep.is_dir():
            for sub in sorted(ep.rglob("*")):
                if sub.is_file():
                    rp_res = sub.resolve()
                    if (
                        "__pycache__" not in sub.parts
                        and sub.name != ".DS_Store"
                        and "pqp_provenance" not in sub.parts
                        and "suite_pqp_provenance" not in sub.parts
                        and "receipts" not in sub.parts
                        and rp_res not in excluded_Generated
                        and rp_res not in seen_resolved
                        and not sub.name.endswith((".pqp.json", ".pqp", ".pqpkey.json", ".pqpkey", ".pub.json", ".pyc"))
                    ):
                        batch_files.append(sub)
                        seen_resolved.add(rp_res)

    digests = [hashlib.sha256(f.read_bytes()).digest() for f in batch_files]
    root_hex, proofs = build_merkle_tree(digests)
    ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    ordered_manifest = {
        "alg": identity["paramSet"],
        "epoch": args.epoch,
        "leaf_count": len(batch_files),
        "merkle_root": root_hex.lower(),
        "mldsa_pub_hex": identity["mldsaPub"].hex() if identity.get("mldsaPub") else "",
        "note": args.note,
        "prev_chain_hash": args.prev_chain_hash.lower(),
        "pub_key_hex": identity["slhPub"].hex(),
        "timestamp_utc": ts_utc,
        "version": "PQP-1.0",
    }
    canonical_bytes = json.dumps(ordered_manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    print(f"[3/5] Signing Merkle Root ({len(batch_files)} artifact(s)) with {identity['paramSet']}...")
    t0 = time.perf_counter()
    if _HAS_OQS and identity["paramSet"] in OQS_SLH_NAMES:
        with oqs.Signature(OQS_SLH_NAMES[identity["paramSet"]], identity["slhSec"]) as s:
            slh_sig = (
                s.sign_with_ctx_str(canonical_bytes, PQP_CONTEXT)
                if hasattr(s, "sign_with_ctx_str")
                else PureFIPS205SHA2(identity["paramSet"], args.workers).sign(canonical_bytes, identity["slhSec"])
            )
    else:
        slh_sig = PureFIPS205SHA2(identity["paramSet"], workers=args.workers).sign(canonical_bytes, identity["slhSec"])

    mldsa_sig = None
    if identity.get("mldsaSec") and _HAS_OQS:
        with oqs.Signature("ML-DSA-65", identity["mldsaSec"]) as ml:
            if hasattr(ml, "sign_with_ctx_str"):
                mldsa_sig = ml.sign_with_ctx_str(canonical_bytes, PQP_CONTEXT)
    sign_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    if not PureFIPS205SHA2(identity["paramSet"]).verify(slh_sig, canonical_bytes, identity["slhPub"]):
        raise RuntimeError("CRITICAL: Post-sign SLH-DSA self-verification failed!")

    chain_hash = hashlib.sha256(canonical_bytes + slh_sig).hexdigest()

    pub_bundle = {
        "version": "PQP-1.0-PUBKEY",
        "param_set": identity["paramSet"],
        "pub_key_sha256": pub_fp,
        "slh_dsa_pub_hex": identity["slhPub"].hex(),
        "mldsa65_pub_hex": ordered_manifest["mldsa_pub_hex"],
    }
    pub_bundle_path.write_text(json.dumps(pub_bundle, indent=2) + "\n", encoding="utf-8", newline="\n")

    ledger_sub = args.ledger_subdir.strip("/") if args.ledger_subdir else ""
    ledger_base = (out_dir / ledger_sub) if ledger_sub else out_dir
    ledger_base.mkdir(parents=True, exist_ok=True)

    epoch_anchor = {
        "type": "PQP-EPOCH-ANCHOR-v1",
        "manifest": ordered_manifest,
        "pub_key_sha256": pub_fp,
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
            for idx, f in enumerate(batch_files)
        ],
    }
    epoch_path = ledger_base / f"pqp_epoch_{args.epoch:04d}.epoch.pqp.json"
    epoch_path.write_text(json.dumps(epoch_anchor, indent=2) + "\n", encoding="utf-8", newline="\n")

    embedded_anchor = {
        "manifest": ordered_manifest,
        "pub_key_sha256": pub_fp,
        "slh_dsa_sig_b64": epoch_anchor["slh_dsa_sig_b64"],
        "mldsa65_sig_b64": epoch_anchor["mldsa65_sig_b64"],
        "chain_hash": chain_hash,
    }
    receipts_dir = ledger_base / "receipts"
    receipts_dir.mkdir(exist_ok=True)
    receipt_paths: List[Path] = []
    seen_names: Dict[str, int] = {}
    for idx, f in enumerate(batch_files):
        cnt = seen_names.get(f.name, 0)
        seen_names[f.name] = cnt + 1
        rec_name = f"{f.name}.pqp.json" if cnt == 0 else f"{idx:04d}_{f.name}.pqp.json"
        rec = {
            "type": "PQP-FILE-RECEIPT-v1",
            "filename": f.name,
            "size_bytes": f.stat().st_size,
            "file_sha256": digests[idx].hex(),
            "leaf_index": idx,
            "merkle_proof": proofs[idx],
            "epoch_chain_hash": chain_hash,
            "epoch_anchor": embedded_anchor,
        }
        rp = (out_dir / rec_name) if (idx == 0 and not ledger_sub) else (receipts_dir / rec_name)
        rp.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8", newline="\n")
        receipt_paths.append(rp)

    print("[4/5] Generating DNSSEC TXT record, Stage-0 bootstrap commands & ISO 18004 QR Witness...")
    dns_host = f"_pqp-trust.{args.domain.strip('.')}"
    dns_part1 = f"v=PQP1; ep={args.epoch}; alg={identity['paramSet']}; pk={pub_fp}; "
    dns_part2 = f"app_sha256={html_sha256}; chain={chain_hash}"
    dns_zone_line = f'{dns_host}. 3600 IN TXT "{dns_part1}" "{dns_part2}"'

    inventory_lines = "\n".join(
        f"  [#{idx:02d}] {digests[idx].hex()}  {f.name} ({f.stat().st_size:,} B)"
        for idx, f in enumerate(batch_files[:40])
    )
    witness_txt = f"""================================================================================
PQP VAULT ({args.version_tag}) — OUT-OF-BAND RELEASE WITNESS & STAGE-0 VERIFICATION
================================================================================
Release Timestamp (UTC) : {ts_utc}
FIPS 205 Algorithm      : {identity['paramSet']} ({len(slh_sig):,} B signature, verified in {sign_ms} ms)
Publisher PubKey SHA256 : {pub_fp}
App File                : pqp_universal_app.html ({len(hardened_bytes):,} bytes, LF-normalized, CSP-locked)
App Exact SHA-256       : {html_sha256}
Batch Merkle Root       : {root_hex} ({len(batch_files)} sealed artifact(s))
Epoch #{args.epoch} Chain Hash     : {chain_hash}

--------------------------------------------------------------------------------
1. READY-TO-PUBLISH DNSSEC TXT RECORD (RFC 1035 MULTI-STRING <=255 CHARS/CHUNK)
--------------------------------------------------------------------------------
{dns_zone_line}

--------------------------------------------------------------------------------
2. STAGE-0 OS BOOTSTRAP VERIFICATION (RUN ONCE BEFORE OPENING GENESIS HTML)
--------------------------------------------------------------------------------
Authenticate your initial download using built-in OS tools before launching:

  • Windows PowerShell:
    (Get-FileHash .\pqp_universal_app.html -Algorithm SHA256).Hash.ToLower()
    Resolve-DnsName -Name {dns_host} -Type TXT

  • macOS Terminal:
    shasum -a 256 ./pqp_universal_app.html
    dig +short TXT {dns_host}

  • Linux / WSL2 Terminal:
    sha256sum ./pqp_universal_app.html
    dig +short TXT {dns_host}

--------------------------------------------------------------------------------
3. SEALED MERKLE BATCH ARTIFACT INVENTORY
--------------------------------------------------------------------------------
{inventory_lines}
================================================================================
"""
    witness_txt_path = out_dir / "RELEASE_WITNESS_AND_DNS.txt"
    witness_txt_path.write_text(witness_txt, encoding="utf-8", newline="\n")

    qr_payload = json.dumps(
        {"v": "PQP1", "e": args.epoch, "a": html_sha256[:32], "p": pub_fp[:32], "c": chain_hash},
        separators=(",", ":"),
    )
    qr_svg = render_qr_svg(qr_payload, module_px=4, margin=2)

    qr_html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>PQP Vault {html.escape(args.version_tag)} — Official Release QR Witness</title>
<style>
  body {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; margin: 14mm; color: #000; background: #fff; line-height: 1.45; }}
  .box {{ border: 2px solid #000; padding: 5mm; }}
  .row {{ display: flex; gap: 8mm; align-items: flex-start; }}
  pre {{ background: #f4f4f5; padding: 3mm; border: 1px solid #ccc; white-space: pre-wrap; word-break: break-all; font-size: 8.5pt; }}
</style></head><body>
<h2 style="margin:0 0 4mm 0;border-bottom:2px solid #000;padding-bottom:2mm;">
  PQP VAULT {html.escape(args.version_tag)} — OFFICIAL POST-QUANTUM RELEASE WITNESS SHEET
</h2>
<div class="row">
  <div class="box" style="text-align:center;">
    {qr_svg}
    <div style="font-size:8pt;font-weight:bold;margin-top:2mm;">ISO 18004 Release Witness ({len(qr_payload)} B)</div>
  </div>
  <div style="flex:1;font-size:9pt;">
    <div><b>Algorithm / Epoch:</b> {html.escape(identity['paramSet'])} | Epoch #{args.epoch} ({ts_utc})</div>
    <div style="margin-top:2mm;"><b>Publisher Master Public Key SHA-256 (Pinned in App):</b><br>{pub_fp}</div>
    <div style="margin-top:2mm;"><b>pqp_universal_app.html Exact SHA-256 ({len(hardened_bytes):,} B):</b><br><b>{html_sha256}</b></div>
    <div style="margin-top:2mm;"><b>Merkle Root ({len(batch_files)} files):</b><br>{root_hex}</div>
    <div style="margin-top:2mm;"><b>Sealed Epoch Chain Hash:</b><br>{chain_hash}</div>
  </div>
</div>
<h4 style="margin:5mm 0 2mm 0;">DNSSEC TXT Record &amp; Stage-0 OS Bootstrap Commands</h4>
<pre>{html.escape(dns_zone_line)}

Windows PowerShell : (Get-FileHash .\pqp_universal_app.html -Algorithm SHA256).Hash.ToLower()
macOS Terminal     : shasum -a 256 ./pqp_universal_app.html
Linux Terminal     : sha256sum ./pqp_universal_app.html</pre>
</body></html>
"""
    qr_html_path = out_dir / "RELEASE_QR_WITNESS.html"
    qr_html_path.write_text(qr_html, encoding="utf-8", newline="\n")

    zip_sha256: Optional[str] = None
    zip_out_str: Optional[str] = None
    if not args.no_zip:
        zip_out = Path(args.zip_out) if args.zip_out else (out_dir / f"PQP_Vault_{args.version_tag}_AirGapped_Release.zip")
        print(f"[5/5] Packaging reproducible byte-preserving archive -> {zip_out}...")
        zip_entries: List[Tuple[str, Path]] = [
            ("pqp_universal_app.html", out_html),
            (receipt_paths[0].name, receipt_paths[0]),
            (epoch_path.name, epoch_path),
            (pub_bundle_path.name, pub_bundle_path),
            (witness_txt_path.name, witness_txt_path),
            (qr_html_path.name, qr_html_path),
            ("build_airgapped_html.py", Path(__file__).resolve()),
        ]
        for rp in receipt_paths[1:]:
            zip_entries.append((f"receipts/{rp.name}", rp))
        for bf in batch_files[1:]:
            zip_entries.append((f"extras/{bf.name}", bf))
        zip_sha256 = write_deterministic_zip(zip_out, zip_entries)
        zip_out_str = str(zip_out)
    else:
        print("[5/5] Completed in-place release directory sealing (--no-zip).")

    summary = {
        "status": "sealed_and_packaged",
        "alg": identity["paramSet"],
        "sign_ms": sign_ms,
        "pub_key_sha256": pub_fp,
        "html_path": str(out_html),
        "html_bytes": len(hardened_bytes),
        "html_sha256": html_sha256,
        "sealed_file_count": len(batch_files),
        "merkle_root": root_hex,
        "chain_hash": chain_hash,
        "dns_txt_record": dns_zone_line,
        "zip_path": zip_out_str,
        "zip_sha256": zip_sha256,
    }
    print(json.dumps(summary, indent=2))
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Deterministic Hardener, Auditor & Category-5 SLH-DSA-SHA2-256s Release Sealer for pqp_universal_app.html"
    )
    ap.add_argument("--input", type=Path, required=True, help="Input pqp_universal_app.html to harden, pin, and seal")
    ap.add_argument("--html-out", type=Path, default=None, help="Optional path to write hardened/pinned HTML directly (e.g. web/pqp_universal_app.html)")
    ap.add_argument("--pin-desktop-py", type=Path, default=None, help="Optional path to src/pqp_enterprise_desktop.py to inject matching OFFICIAL_RELEASE_PUBKEY_FP")
    ap.add_argument("--prepare-only", action="store_true", help="Run pre-PyInstaller HTML hardening, zero-URL audit & key pinning without sealing installers yet")
    ap.add_argument("--pin-only-fp", default="", help="Pin a 64-hex public-key SHA-256 directly without loading a private key (for air-gapped signing ceremonies)")
    ap.add_argument("--out-dir", type=Path, default=Path("./pqp_airgapped_release"), help="Output release folder")
    ap.add_argument("--ledger-subdir", default="", help="Optional subdirectory under --out-dir for epoch & receipts (e.g. pqp_provenance)")
    ap.add_argument("--no-zip", action="store_true", help="Skip creating nested .zip (used by OS installer builders)")
    ap.add_argument("--skip-copy-html", action="store_true", help="Harden --input in-place without copying HTML into --out-dir")
    ap.add_argument("--zip-out", type=Path, default=None, help="Optional explicit path for reproducible .zip output")
    ap.add_argument("--key", type=Path, default=None, help="Path to Master Release .pqpkey.json")
    ap.add_argument("--generate-key", action="store_true", help="Generate a new Master Release .pqpkey.json at --key")
    ap.add_argument(
        "--param",
        choices=list(FIPS205_PARAMS.keys()),
        default="SLH-DSA-SHA2-256s",
        help="FIPS 205 profile when --generate-key is used (default: Category-5 SLH-DSA-SHA2-256s)",
    )
    ap.add_argument("--hybrid-mldsa", action="store_true", help="Co-sign with FIPS 204 ML-DSA-65 if liboqs is installed")
    ap.add_argument("--passphrase-env", default="", help="Environment variable holding keyfile passphrase")
    ap.add_argument("--domain", default="yourdomain.example", help="Domain name for generated _pqp-trust DNSSEC TXT record")
    ap.add_argument("--version-tag", default="v1.1.0", help="Release version tag")
    ap.add_argument("--epoch", type=int, default=1, help="Release causal ledger epoch index")
    ap.add_argument("--prev-chain-hash", default="0" * 64, help="64-hex predecessor epoch chain_hash")
    ap.add_argument("--note", default="Official Air-Gapped PQP Vault v1.1.0 Release", help="Release manifest note")
    ap.add_argument("--extra-files", nargs="*", default=[], help="Optional extra installers/files/folders to include in Merkle batch")
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 8, help="Worker threads for SLH-DSA hypertree")
    args = ap.parse_args()
    run_build_and_seal(args)


if __name__ == "__main__":
    main()
