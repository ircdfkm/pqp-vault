#!/usr/bin/env bash
# ==============================================================================
# One-Command Linux v1.1.0 Builder:
#   - Audits, CSP-locks & pins `web/pqp_universal_app.html` + `src/pqp_enterprise_desktop.py`
#     via `tools/build_airgapped_html.py` BEFORE freezing binaries!
#   - Builds `pqp-vault_1.1.0_<arch>.deb`, `PQP_Vault-1.1.0-<arch>.AppImage`, & `.tar.gz`
#   - Seals all Linux installers + `pqp_universal_app.html` under Category-5 SLH-DSA-SHA2-256s
#     and emits `RELEASE_WITNESS_AND_DNS.txt` + `RELEASE_QR_WITNESS.html`.
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

ARCH_UNAME="$(uname -m)"
if [ "$ARCH_UNAME" = "x86_64" ]; then
    DEB_ARCH="amd64"
    APPIMG_ARCH="x86_64"
elif [ "$ARCH_UNAME" = "aarch64" ]; then
    DEB_ARCH="arm64"
    APPIMG_ARCH="aarch64"
else
    DEB_ARCH="$ARCH_UNAME"
    APPIMG_ARCH="$ARCH_UNAME"
fi

echo "=== [1/6] Preparing Clean Linux Build Environment ($ARCH_UNAME) ==="
python3 -m venv .venv_linux_build
source .venv_linux_build/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

mkdir -p dist/installers

EPHEMERAL_KEY=0
RELEASE_KEY="${PQP_RELEASE_KEY_PATH:-}"
PIN_ONLY_FP="${PQP_OFFICIAL_PUBKEY_FP:-}"
DOMAIN_NAME="${PQP_DOMAIN:-pqpvault.example}"

if [ -n "$PIN_ONLY_FP" ]; then
    echo "=== [2/6] Auditing CSP Air-Gapped HTML & Pinning Offline Public Key (${PIN_ONLY_FP:0:16}...) ==="
    python3 -B tools/build_airgapped_html.py --prepare-only \
        --input web/pqp_universal_app.html \
        --html-out web/pqp_universal_app.html \
        --pin-desktop-py src/pqp_enterprise_desktop.py \
        --pin-only-fp "$PIN_ONLY_FP"
else
    if [ -z "$RELEASE_KEY" ]; then
        EPHEMERAL_KEY=1
        RELEASE_KEY="dist/installers/_ephemeral_master_256s.pqpkey.json"
        export PQP_BUILD_PASS="pqp-linux-release-$(openssl rand -hex 16)"
        echo "=== [2/6] Minting Category-5 SLH-DSA-SHA2-256s Key & Hardening Air-Gapped HTML ==="
        python3 -B tools/build_airgapped_html.py --prepare-only \
            --input web/pqp_universal_app.html \
            --html-out web/pqp_universal_app.html \
            --pin-desktop-py src/pqp_enterprise_desktop.py \
            --key "$RELEASE_KEY" --generate-key --param SLH-DSA-SHA2-256s \
            --passphrase-env PQP_BUILD_PASS --out-dir dist/installers
    else
        echo "=== [2/6] Hardening Air-Gapped HTML & Pinning Master Key ($RELEASE_KEY) ==="
        python3 -B tools/build_airgapped_html.py --prepare-only \
            --input web/pqp_universal_app.html \
            --html-out web/pqp_universal_app.html \
            --pin-desktop-py src/pqp_enterprise_desktop.py \
            --key "$RELEASE_KEY" --passphrase-env PQP_BUILD_PASS --out-dir dist/installers
    fi
fi

echo "=== [3/6] Freezing Standalone Binaries (pqp-vault GUI + pqp-cli + Bundled Air-Gapped HTML) ==="
pyinstaller --noconfirm --clean packaging/linux/PQP_Vault_Linux.spec
./dist/pqp-vault/pqp-cli --version

echo "=== [4/6] Building Standalone Debian/Ubuntu .deb Installer (v1.1.0) ==="
DEB_STAGE="$(mktemp -d)"
mkdir -p "$DEB_STAGE/DEBIAN" \
         "$DEB_STAGE/opt/pqp-vault" \
         "$DEB_STAGE/usr/bin" \
         "$DEB_STAGE/usr/share/applications" \
         "$DEB_STAGE/usr/share/mime/packages" \
         "$DEB_STAGE/usr/share/icons/hicolor/256x256/apps" \
         "$DEB_STAGE/usr/share/icons/hicolor/512x512/apps" \
         "$DEB_STAGE/usr/share/icons/hicolor/scalable/apps"

cp -a dist/pqp-vault/. "$DEB_STAGE/opt/pqp-vault/"
ln -sf /opt/pqp-vault/pqp-vault "$DEB_STAGE/usr/bin/pqp-vault"
ln -sf /opt/pqp-vault/pqp-cli   "$DEB_STAGE/usr/bin/pqp-cli"

cp packaging/linux/pqp-vault.desktop  "$DEB_STAGE/usr/share/applications/pqp-vault.desktop"
cp packaging/linux/pqp-vault-mime.xml "$DEB_STAGE/usr/share/mime/packages/pqp-vault.xml"
cp assets/pqp_vault_256.png           "$DEB_STAGE/usr/share/icons/hicolor/256x256/apps/pqp-vault.png"
cp assets/pqp_vault_512.png           "$DEB_STAGE/usr/share/icons/hicolor/512x512/apps/pqp-vault.png"
cp assets/pqp_vault.svg               "$DEB_STAGE/usr/share/icons/hicolor/scalable/apps/pqp-vault.svg"

INST_KB=$(du -sk "$DEB_STAGE/opt" | awk '{print $1}')
cat > "$DEB_STAGE/DEBIAN/control" <<EOF
Package: pqp-vault
Version: 1.1.0
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INST_KB}
Conflicts: pqp-vault-lite
Maintainer: PQP Vault Contributors <noreply@pqpvault.local>
Description: Standalone Post-Quantum Provenance & Merkle Timestamping (FIPS 205 SLH-DSA)
 Local-first desktop GUI, CLI, and CSP-locked air-gapped Web verifier for sealing
 and auditing files with NIST FIPS 205 SLH-DSA and RFC 6962 binary Merkle trees.
EOF

cat > "$DEB_STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database /usr/share/mime || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications || true
fi
EOF
chmod 0755 "$DEB_STAGE/DEBIAN/postinst"
cp "$DEB_STAGE/DEBIAN/postinst" "$DEB_STAGE/DEBIAN/postrm"

dpkg-deb --root-owner-group --build "$DEB_STAGE" "dist/installers/pqp-vault_1.1.0_${DEB_ARCH}.deb"
rm -rf "$DEB_STAGE"

echo "=== [5/6] Building Universal Tarball & Static-Runtime AppImage (v1.1.0) ==="
TAR_STAGE="$(mktemp -d)/pqp-vault-1.1.0-linux-${ARCH_UNAME}"
mkdir -p "$TAR_STAGE"
cp -a dist/pqp-vault/. "$TAR_STAGE/"
cp packaging/linux/pqp-vault.desktop  "$TAR_STAGE/"
cp packaging/linux/pqp-vault-mime.xml "$TAR_STAGE/"

cat > "$TAR_STAGE/install_user.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/.local/opt/pqp-vault"
mkdir -p "$DEST" "$HOME/.local/bin" "$HOME/.local/share/applications" \
         "$HOME/.local/share/mime/packages" "$HOME/.local/share/icons/hicolor/256x256/apps"
cp -a "$DIR"/. "$DEST/"
ln -sf "$DEST/pqp-vault" "$HOME/.local/bin/pqp-vault"
ln -sf "$DEST/pqp-cli"   "$HOME/.local/bin/pqp-cli"
sed "s|Exec=pqp-vault|Exec=$DEST/pqp-vault|g" "$DIR/pqp-vault.desktop" > "$HOME/.local/share/applications/pqp-vault.desktop"
cp "$DIR/pqp-vault-mime.xml" "$HOME/.local/share/mime/packages/pqp-vault.xml"
cp "$DEST/assets/pqp_vault_256.png" "$HOME/.local/share/icons/hicolor/256x256/apps/pqp-vault.png"
command -v update-mime-database >/dev/null 2>&1 && update-mime-database "$HOME/.local/share/mime" || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$HOME/.local/share/applications" || true
echo "Installed PQP Vault v1.1.0 to $DEST (zero sudo required)."
EOF
chmod +x "$TAR_STAGE/install_user.sh"
tar -C "$(dirname "$TAR_STAGE")" -czf "dist/installers/pqp-vault-1.1.0-linux-${ARCH_UNAME}.tar.gz" "$(basename "$TAR_STAGE")"
rm -rf "$(dirname "$TAR_STAGE")"

APPDIR="$(mktemp -d)/PQP_Vault.AppDir"
mkdir -p "$APPDIR/usr/bin"
cp -a dist/pqp-vault/. "$APPDIR/usr/bin/"
cp packaging/linux/pqp-vault.desktop "$APPDIR/pqp-vault.desktop"
cp assets/pqp_vault_256.png "$APPDIR/pqp-vault.png"
ln -sf pqp-vault.png "$APPDIR/.DirIcon"
cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
if [ "${1:-}" = "cli" ]; then
    shift
    exec "$HERE/usr/bin/pqp-cli" "$@"
fi
exec "$HERE/usr/bin/pqp-vault" "$@"
EOF
chmod +x "$APPDIR/AppRun"

APPIMAGETOOL_BIN="$(command -v appimagetool || true)"
if [ -z "$APPIMAGETOOL_BIN" ] && command -v curl >/dev/null 2>&1; then
    TMP_AIT="/tmp/appimagetool-${APPIMG_ARCH}.AppImage"
    if curl -fsSL -o "$TMP_AIT" "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${APPIMG_ARCH}.AppImage" 2>/dev/null; then
        chmod +x "$TMP_AIT"
        APPIMAGETOOL_BIN="$TMP_AIT"
    fi
fi

if [ -n "$APPIMAGETOOL_BIN" ]; then
    ARCH="$APPIMG_ARCH" "$APPIMAGETOOL_BIN" --appimage-extract-and-run "$APPDIR" \
        "dist/installers/PQP_Vault-1.1.0-${APPIMG_ARCH}.AppImage" || true
fi
rm -rf "$(dirname "$APPDIR")"

if [ -z "$PIN_ONLY_FP" ]; then
    echo "=== [6/6] Sealing Air-Gapped HTML + Linux Installers Under Category-5 SLH-DSA-SHA2-256s ==="
    python3 -B tools/build_airgapped_html.py --no-zip \
        --input web/pqp_universal_app.html \
        --extra-files dist/installers \
        --out-dir dist/installers \
        --ledger-subdir pqp_provenance \
        --key "$RELEASE_KEY" \
        --passphrase-env PQP_BUILD_PASS \
        --domain "$DOMAIN_NAME" \
        --version-tag "v1.1.0" \
        --note "Linux v1.1.0 Release (.deb + .AppImage + .tar.gz + Air-Gapped HTML)"
    if [ "$EPHEMERAL_KEY" -eq 1 ]; then
        rm -f "$RELEASE_KEY"
        unset PQP_BUILD_PASS
    fi
else
    cp web/pqp_universal_app.html dist/installers/pqp_universal_app.html
    echo "=== [6/6] Offline Pin Mode Complete — Sign dist/installers on Air-Gapped Machine ==="
fi

echo "DONE! Linux v1.1.0 packages & witnesses ready in $REPO_ROOT/dist/installers:"
ls -lh dist/installers
