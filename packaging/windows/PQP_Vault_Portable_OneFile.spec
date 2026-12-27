# -*- mode: python ; coding: utf-8 -*-
import os

REPO_ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))
ICON_PATH = os.path.join(REPO_ROOT, "assets", "pqp_vault.ico")
VER_PATH  = os.path.join(SPECPATH, "win_version_info.txt")

a = Analysis(
    [os.path.join(REPO_ROOT, "src", "pqp_enterprise_desktop.py")],
    pathex=[os.path.join(REPO_ROOT, "src")],
    binaries=[],
    datas=[
        (os.path.join(REPO_ROOT, "assets"), "assets"),
        (os.path.join(REPO_ROOT, "web"), "web"),
        (os.path.join(REPO_ROOT, "LICENSE.txt"), "."),
    ],
    hiddenimports=["cryptography", "cryptography.hazmat.primitives.ciphers.aead"],
    excludes=["matplotlib", "scipy", "pandas", "numpy", "pytest"],
    noarchive=False,
    optimize=1,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="PQP_Vault_Portable_1.1.0_win64",
    debug=False,
    strip=False,
    upx=False,
    console=False,
    icon=ICON_PATH,
    version=VER_PATH,
)
