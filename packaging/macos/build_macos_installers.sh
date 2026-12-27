#!/usr/bin/env bash
# ==============================================================================
# One-Command macOS v1.1.0 Builder (Apple Silicon arm64 / Intel x86_64):
#   - Audits, CSP-locks & pins `web/pqp_universal_app.html` + `src/pqp_enterprise_desktop.py`
#     via `tools/build_airgapped_html.py` BEFORE freezing `PQP Vault.app`!
#   - Packages `PQP_Vault_1.1.0_macOS_<arch>.dmg` (including top-level Air-Gapped HTML)
#     and Enterprise MDM `PQP_Vault_1.1.0_macOS_<arch>.pkg`
#   - Seals all macOS installers + `pqp_universal_app.html` under Category-5 SLH-DSA-SHA2-256s
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"
MAC_ARCH="$(uname -m)"

echo "=== [1/7] Generating Native macOS .icns from 512px PNG ==="
ICONSET_DIR="$(mktemp -d)/pqp_vault.iconset"
mkdir -p "$ICONSET_DIR"
SRC_PNG="assets/pqp_vault_512.png"
for sz in 16 32 128 256; do
    sips -z $sz $sz "$SRC_PNG" --out "$ICONSET_DIR/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z $sz2 $sz2 "$SRC_PNG" --out "$ICONSET_DIR/icon_${sz}x${sz}@2x.png" >/dev/null
done
cp "$SRC_PNG" "$ICONSET_DIR/icon_512x512.png"
cp "$SRC_PNG" "$ICONSET_DIR/icon_512x512@2x.png"
iconutil -c icns "$ICONSET_DIR" -o "assets/pqp_vault.icns"
rm -rf "$(dirname "$ICONSET_DIR")"

echo "=== [2/7] Building Clean macOS Python Virtual Environment ==="
python3 -m venv .venv_mac_build
source .venv_mac_build/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

mkdir -p dist/installers

EPHEMERAL_KEY=0
RELEASE_KEY="${PQP_RELEASE_KEY_PATH:-}"
PIN_ONLY_FP="${PQP_OFFICIAL_PUBKEY_FP:-}"
DOMAIN_NAME="${PQP_DOMAIN:-pqpvault.example}"

if [ -n "$PIN_ONLY_FP" ]; then
    echo "=== [3/7] Auditing CSP Air-Gapped HTML & Pinning Offline Public Key (${PIN_ONLY_FP:0:16}...) ==="
    python3 -B tools/build_airgapped_html.py --prepare-only \
        --input web/pqp_universal_app.html \
        --html-out web/pqp_universal_app.html \
        --pin-desktop-py src/pqp_enterprise_desktop.py \
        --pin-only-fp "$PIN_ONLY_FP"
else
    if [ -z "$RELEASE_KEY" ]; then
        EPHEMERAL_KEY=1
        RELEASE_KEY="dist/installers/_ephemeral_master_256s.pqpkey.json"
        export PQP_BUILD_PASS="pqp-mac-release-$(openssl rand -hex 16)"
        echo "=== [3/7] Minting Category-5 SLH-DSA-SHA2-256s Key & Hardening Air-Gapped HTML ==="
        python3 -B tools/build_airgapped_html.py --prepare-only \
            --input web/pqp_universal_app.html \
            --html-out web/pqp_universal_app.html \
            --pin-desktop-py src/pqp_enterprise_desktop.py \
            --key "$RELEASE_KEY" --generate-key --param SLH-DSA-SHA2-256s \
            --passphrase-env PQP_BUILD_PASS --out-dir dist/installers
    else
        echo "=== [3/7] Hardening Air-Gapped HTML & Pinning Master Key ($RELEASE_KEY) ==="
        python3 -B tools/build_airgapped_html.py --prepare-only \
            --input web/pqp_universal_app.html \
            --html-out web/pqp_universal_app.html \
            --pin-desktop-py src/pqp_enterprise_desktop.py \
            --key "$RELEASE_KEY" --passphrase-env PQP_BUILD_PASS --out-dir dist/installers
    fi
fi

echo "=== [4/7] Freezing PQP Vault.app + pqp-cli (Bundling Air-Gapped HTML) ==="
pyinstaller --noconfirm --clean packaging/macos/PQP_Vault_macOS.spec
"./dist/PQP Vault.app/Contents/MacOS/pqp-cli" --version

echo "=== [5/7] Code Signing PQP Vault.app ==="
if [ -n "${APPLE_DEVELOPER_ID_APP:-}" ]; then
    codesign --force --deep --options runtime --timestamp \
        --entitlements packaging/macos/entitlements.plist \
        --sign "$APPLE_DEVELOPER_ID_APP" "dist/PQP Vault.app"
else
    codesign --force --deep -s - "dist/PQP Vault.app"
fi

echo "=== [6/7] Building Drag-to-Applications .dmg & Enterprise .pkg (v1.1.0) ==="
DMG_STAGE="$(mktemp -d)"
cp -R "dist/PQP Vault.app" "$DMG_STAGE/"
ln -s /Applications "$DMG_STAGE/Applications"
cp web/pqp_universal_app.html "$DMG_STAGE/pqp_universal_app.html"

DMG_OUT="dist/installers/PQP_Vault_1.1.0_macOS_${MAC_ARCH}.dmg"
rm -f "$DMG_OUT"
hdiutil create -volname "PQP Vault 1.1.0" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_OUT"
rm -rf "$DMG_STAGE"

PKG_ROOT="$(mktemp -d)"
mkdir -p "$PKG_ROOT/Applications" "$PKG_ROOT/usr/local/bin"
cp -R "dist/PQP Vault.app" "$PKG_ROOT/Applications/"
ln -s "/Applications/PQP Vault.app/Contents/MacOS/pqp-cli" "$PKG_ROOT/usr/local/bin/pqp-cli"

PKG_OUT="dist/installers/PQP_Vault_1.1.0_macOS_${MAC_ARCH}.pkg"
if [ -n "${APPLE_DEVELOPER_ID_INSTALLER:-}" ]; then
    pkgbuild --root "$PKG_ROOT" --identifier "org.pqpvault.pkg" --version "1.1.0" \
        --sign "$APPLE_DEVELOPER_ID_INSTALLER" "$PKG_OUT"
else
    pkgbuild --root "$PKG_ROOT" --identifier "org.pqpvault.pkg" --version "1.1.0" "$PKG_OUT"
fi
rm -rf "$PKG_ROOT"

if [ -n "${APPLE_DEVELOPER_ID_APP:-}" ] && [ -n "${APPLE_NOTARY_PROFILE:-}" ]; then
    xcrun notarytool submit "$DMG_OUT" --keychain-profile "$APPLE_NOTARY_PROFILE" --wait
    xcrun stapler staple "$DMG_OUT"
fi

if [ -z "$PIN_ONLY_FP" ]; then
    echo "=== [7/7] Sealing Air-Gapped HTML + macOS Installers Under Category-5 SLH-DSA-SHA2-256s ==="
    python3 -B tools/build_airgapped_html.py --no-zip \
        --input web/pqp_universal_app.html \
        --extra-files dist/installers \
        --out-dir dist/installers \
        --ledger-subdir pqp_provenance \
        --key "$RELEASE_KEY" \
        --passphrase-env PQP_BUILD_PASS \
        --domain "$DOMAIN_NAME" \
        --version-tag "v1.1.0" \
        --note "macOS v1.1.0 Release (${MAC_ARCH} .dmg + .pkg + Air-Gapped HTML)"
    if [ "$EPHEMERAL_KEY" -eq 1 ]; then
        rm -f "$RELEASE_KEY"
        unset PQP_BUILD_PASS
    fi
else
    cp web/pqp_universal_app.html dist/installers/pqp_universal_app.html
    echo "=== [7/7] Offline Pin Mode Complete — Sign dist/installers on Air-Gapped Machine ==="
fi

echo "DONE! macOS v1.1.0 .dmg and .pkg installers ready in $REPO_ROOT/dist/installers:"
ls -lh dist/installers
