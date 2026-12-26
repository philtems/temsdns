#!/usr/bin/env bash
# ============================================================================
# Compile temsdns pour Windows (x86_64-pc-windows-gnu) et produit l'installateur
# NSIS temsdns-Setup-<version>.exe dans dist/windows/.
#
# Usage :
#   scripts/windows/build-installer.sh
#
# Variables optionnelles :
#   TARGET          cible Rust (défaut : x86_64-pc-windows-gnu)
#   NSIS_MAKENSIS   chemin du lanceur makensis à utiliser
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$ROOT"

TARGET="${TARGET:-x86_64-pc-windows-gnu}"
BUILD_DIR="$ROOT/build/windows"
DIST_DIR="$ROOT/dist/windows"
PAYLOAD_DIR="$BUILD_DIR/payload"
PACKAGING_DIR="$ROOT/packaging/windows"

die() {
  echo "Erreur : $*" >&2
  exit 1
}

command -v cargo >/dev/null 2>&1 || die "cargo introuvable."
command -v file >/dev/null 2>&1 || die "file introuvable."
command -v sha256sum >/dev/null 2>&1 || die "sha256sum introuvable."

if command -v rustup >/dev/null 2>&1; then
  if ! rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
    die "cible Rust '$TARGET' non installée (rustup target add $TARGET)."
  fi
fi

if [[ -n "${NSIS_MAKENSIS:-}" ]]; then
  MAKENSIS="$NSIS_MAKENSIS"
elif command -v makensis >/dev/null 2>&1; then
  MAKENSIS="$(command -v makensis)"
elif command -v nsis-linux-makensis >/dev/null 2>&1; then
  MAKENSIS="$(command -v nsis-linux-makensis)"
elif [[ -x /usr/lib/nsis-linux-x64/bin/makensis ]]; then
  MAKENSIS="/usr/lib/nsis-linux-x64/bin/makensis"
else
  die "makensis introuvable (installez nsis-linux-x64 ou définissez NSIS_MAKENSIS)."
fi

if command -v magick >/dev/null 2>&1; then
  CONVERT=(magick)
elif command -v convert >/dev/null 2>&1; then
  CONVERT=(convert)
else
  die "ImageMagick (convert ou magick) introuvable pour générer le fichier .ico."
fi

ICON_PNG="$ROOT/icons/temsdns.png"
[[ -f "$ICON_PNG" ]] || die "icône introuvable : $ICON_PNG"

VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)"
[[ -n "$VERSION" ]] || die "version introuvable dans Cargo.toml."
case "$VERSION" in
  *.*.*.*) VERSION_QUAD="$VERSION" ;;
  *.*.*)   VERSION_QUAD="${VERSION}.0" ;;
  *)       die "format de version inattendu dans Cargo.toml : $VERSION" ;;
esac

echo "==> Nettoyage de $BUILD_DIR"
rm -rf "$BUILD_DIR"
mkdir -p "$PAYLOAD_DIR/bin" "$PAYLOAD_DIR/config" "$PAYLOAD_DIR/assets" "$DIST_DIR"

echo "==> Compilation de temsdns pour $TARGET (release)"
cargo build --release --target "$TARGET" --bins

TARGET_RELEASE="$ROOT/target/$TARGET/release"
for bin in temsdns.exe temsdns-query.exe temsdns-keygen.exe; do
  src="$TARGET_RELEASE/$bin"
  [[ -f "$src" ]] || die "binaire compilé introuvable : $src"
  lxp --good "$src"
  cp "$src" "$PAYLOAD_DIR/bin/$bin"
done

echo "==> Génération de l'icône ICO depuis icons/temsdns.png"
ICON_ICO="$PAYLOAD_DIR/assets/temsdns.ico"
"${CONVERT[@]}" "$ICON_PNG" -background none \
  -define icon:auto-resize=256,128,64,48,32,16 "$ICON_ICO"
[[ -s "$ICON_ICO" ]] || die "génération de l'icône ICO échouée."

cp "$PACKAGING_DIR/temsdns.conf" "$PAYLOAD_DIR/config/temsdns.conf"

OUTFILE="$DIST_DIR/temsdns-Setup-${VERSION}.exe"
echo "==> Génération de l'installateur NSIS : $OUTFILE"
"$MAKENSIS" -WX -V2 \
  -DAPP_NAME="temsdns" \
  -DAPP_ID="temsdns" \
  -DAPP_VERSION="$VERSION" \
  -DAPP_VERSION_QUAD="$VERSION_QUAD" \
  -DAPP_PUBLISHER="Philippe TEMESI" \
  -DPAYLOAD_DIR="$PAYLOAD_DIR" \
  -DICON_FILE="$ICON_ICO" \
  -DDNS_SCRIPT="$PACKAGING_DIR/set-dns.ps1" \
  -DRESTORE_DNS_SCRIPT="$PACKAGING_DIR/restore-dns.ps1" \
  -DOUTFILE="$OUTFILE" \
  "$PACKAGING_DIR/installer.nsi"

[[ -s "$OUTFILE" ]] || die "installateur non produit : $OUTFILE"
magic="$(od -An -tx1 -N2 "$OUTFILE" | tr -d ' \n')"
[[ "$magic" == "4d5a" ]] || die "en-tête PE invalide (MZ attendu, obtenu : $magic)."

echo
echo "Installateur généré : $OUTFILE"
ls -lh "$OUTFILE"
file "$OUTFILE"
sha256sum "$OUTFILE"
