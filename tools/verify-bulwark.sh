#!/usr/bin/env bash
# Download the pinned MCP Bulwark release for linux/amd64 into DIR/bulwark
# and check it (spec 012 AC-2, T-09):
#   1. checksums.txt carries a keyless Sigstore signature from Bulwark's own
#      release workflow at the pinned tag (checked when cosign is installed,
#      or always with REQUIRE_COSIGN=1);
#   2. the archive matches checksums.txt and the hash pinned here;
#   3. the extracted binary matches the hash Intake itself pins.
# Usage: BULWARK_VERSION=… BULWARK_ARCHIVE_SHA256=… BULWARK_BINARY_SHA256=… tools/verify-bulwark.sh DIR
set -euo pipefail
dir=${1:?usage: verify-bulwark.sh DIR}
: "${BULWARK_VERSION:?}" "${BULWARK_ARCHIVE_SHA256:?}" "${BULWARK_BINARY_SHA256:?}"
base="https://github.com/1337-llama/Robust-MCP-Bulwark/releases/download/v${BULWARK_VERSION}"
archive="bulwark_${BULWARK_VERSION}_linux_amd64.tar.gz"
identity="https://github.com/1337-llama/Robust-MCP-Bulwark/.github/workflows/release.yml@refs/tags/v${BULWARK_VERSION}"

if [ -f "$dir/bulwark" ] && echo "${BULWARK_BINARY_SHA256}  $dir/bulwark" | sha256sum -c --quiet - 2>/dev/null; then
  echo "verify-bulwark: $dir/bulwark is already the pinned v${BULWARK_VERSION}"
  exit 0
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for f in checksums.txt checksums.txt.sigstore.json "$archive"; do
  curl -fsSL --retry 3 -o "$work/$f" "$base/$f"
done
if command -v cosign >/dev/null; then
  cosign verify-blob --bundle "$work/checksums.txt.sigstore.json" \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$work/checksums.txt"
elif [ "${REQUIRE_COSIGN:-0}" = 1 ]; then
  echo "verify-bulwark: cosign is required (REQUIRE_COSIGN=1) but not installed" >&2
  exit 1
else
  echo "verify-bulwark: cosign not installed; checking the pinned hashes only" >&2
fi
(cd "$work" && sha256sum --ignore-missing -c checksums.txt | grep -q "^$archive: OK$")
echo "${BULWARK_ARCHIVE_SHA256}  $work/$archive" | sha256sum -c --quiet -
tar -xzf "$work/$archive" -C "$work" bulwark
echo "${BULWARK_BINARY_SHA256}  $work/bulwark" | sha256sum -c --quiet -
mkdir -p "$dir"
install -m 0755 "$work/bulwark" "$dir/bulwark"
echo "verify-bulwark: installed MCP Bulwark v${BULWARK_VERSION} at $dir/bulwark"
