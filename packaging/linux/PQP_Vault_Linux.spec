# -*- mode: python ; coding: utf-8 -*-
import os

REPO_ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))
common_datas = [
    (os.path.join(REPO_ROOT, "assets"), "assets"),
    (os.path.join(REPO_ROOT, "web"), "web"),
    (os.path.join(REPO_ROOT, "LICENSE.txt"), "."),
]
common_hidden = ["cryptography", "cryptography.hazmat.primitives.ciphers.aead"]

a_gui = Analysis(
    [os.path.join(REPO_ROOT, "src", "pqp_enterprise_desktop.py")],
    pathex=[os.path.join(REPO_ROOT, "src")],
    binaries=[],
    datas=common_datas,
    hiddenimports=common_hidden,
    excludes=["matplotlib", "scipy", "pandas", "numpy", "pytest"],
    noarchive=False,
    optimize=1,
)
pyz_gui = PYZ(a_gui.pure)
exe_gui = EXE(
    pyz_gui, a_gui.scripts, [], exclude_binaries=True,
    name="pqp-vault", debug=False, strip=True, upx=False, console=False,
)

a_cli = Analysis(
    [os.path.join(REPO_ROOT, "src", "pqp_cli_entry.py")],
    pathex=[os.path.join(REPO_ROOT, "src")],
    binaries=[], datas=[], hiddenimports=common_hidden,
    excludes=["tkinter", "matplotlib", "scipy", "pandas", "numpy", "pytest"],
    noarchive=False, optimize=1,
)
pyz_cli = PYZ(a_cli.pure)
exe_cli = EXE(
    pyz_cli, a_cli.scripts, [], exclude_binaries=True,
    name="pqp-cli", debug=False, strip=True, upx=False, console=True,
)

coll = COLLECT(
    exe_gui, a_gui.binaries, a_gui.datas,
    exe_cli, a_cli.binaries, a_cli.datas,
    strip=True, upx=False, name="pqp-vault",
)
