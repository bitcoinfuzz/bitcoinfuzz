#!/usr/bin/env bash
set -euo pipefail

BASE_SHA="${1:-}"
HEAD_SHA="${2:-}"

# -w: whitespace-only churn must not pull a module into the build.
CHANGED_FILES="$(git diff -w --name-only "$BASE_SHA" "$HEAD_SHA")"

declare -A MODULE_FLAGS=(
  [bitcoin]="-DBITCOIN_CORE"
  [rustbitcoin]="-DRUST_BITCOIN"
  [bitcoinrs]="-DBITCOIN_RS"
  [rustpsbt]="-DRUST_PSBT"
  [rustminiscript]="-DRUST_MINISCRIPT"
  [bitcoinerlabminiscript]="-DBITCOINERLAB_MINISCRIPT"
  [btcd]="-DBTCD"
  [gocoin]="-DGOCOIN"
  [nbitcoin]="-DNBITCOIN"
  [lnd]="-DLND"
  [ldk]="-DLDK"
  [eclair]="-DECLAIR"
  [nlightning]="-DNLIGHTNING"
  [electrum]="-DELECTRUM"
  [pybitcoinkernel]="-DPYBITCOINKERNEL"
  [rustbitcoinkernel]="-DRUSTBITCOINKERNEL"
  [bitcoinkernel]="-DBITCOINKERNEL"
  [bitcoinkernelvariant]="-DBITCOINKERNEL_VARIANT"
  [btcverified]="-DBTC_VERIFIED"
  [clightning]="-DCLIGHTNING"
  [lightningkmp]="-DLIGHTNING_KMP"
  [bitcoinj]="-DBITCOINJ"
  [bitcoins]="-DBITCOINS"
  [decredsecp256k1]="-DDECRED_SECP256K1"
  [secp256k1]="-DSECP256K1"
  [nbitcoinsecp256k1]="-DNBITCOIN_SECP256K1"
  [rustk256]="-DRUST_K256"
  [libwallycore]="-DLIBWALLY_CORE"
  [rustmusig2]="-DRUST_MUSIG2"
  [rustcryptoaes]="-DRUSTCRYPTO_AES"
  [bdksp]="-DBDK_SP"
  [bluewalletsp]="-DBLUEWALLET_SP"
  [spdk]="-DSPDK"
  [rustreexo]="-DRUSTREEXO"
  [utreexo]="-DUTREEXO"
  [pycoin]="-DPYCOIN"
  [pyhdwallet]="-DPYHDWALLET"
  [libbitcoinsystem]="-DLIBBITCOIN_SYSTEM"
)

# Keep deletions within surviving modules, but do not build removed modules.
mapfile -t MODULES < <(
  echo "$CHANGED_FILES" \
    | awk -F/ '/^modules\/[^/]+\// { print $2 }' \
    | sort -u \
    | while IFS= read -r module; do
        if git cat-file -e "$HEAD_SHA:modules/$module" 2>/dev/null; then
          printf '%s\n' "$module"
        fi
      done
)

# The variant clones with the base kernel checkout as its reference.
if [[ " ${MODULES[*]} " == *" bitcoinkernelvariant "* &&
      " ${MODULES[*]} " != *" bitcoinkernel "* ]]; then
  MODULES=(bitcoinkernel "${MODULES[@]}")
fi

# If no modules were changed, default to bitcoin and rustbitcoin
DEFAULT_FLAGS="-DBITCOIN_CORE -DRUST_BITCOIN"
DEFAULT_SELECTED_MODULES="fallback: bitcoin,rustbitcoin"

if [ "${#MODULES[@]}" -eq 0 ]; then
  CXXFLAGS="$DEFAULT_FLAGS"
  SELECTED_MODULES="$DEFAULT_SELECTED_MODULES"
else
  FLAGS=()
  for module in "${MODULES[@]}"; do
    if [ -z "${MODULE_FLAGS[$module]:-}" ]; then
      echo "::error::No CXXFLAG mapping configured for module '$module'" >&2
      exit 1
    fi
    FLAGS+=("${MODULE_FLAGS[$module]}")
  done
  CXXFLAGS="${FLAGS[*]}"
  SELECTED_MODULES="$(IFS=,; echo "${MODULES[*]}")"
fi

echo "Selected modules: $SELECTED_MODULES" >&2
echo "Resolved CXXFLAGS: $CXXFLAGS" >&2
echo "cxxflags=$CXXFLAGS"
