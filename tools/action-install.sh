#!/usr/bin/env bash
# Install step of action.yml (spec 012 AC-5). Puts `intake` and `bulwark`
# side by side in $RUNNER_TEMP/tool-intake/bin and adds it to PATH.
#   release: the Intake release's checksums.txt must carry a keyless
#     Sigstore signature from this repository's release workflow at that
#     tag; the archive must match it. Bulwark is checked the same way
#     against its own release workflow, plus the hashes pinned in action.yml.
#   source: builds from the action's checkout (this repository's CI).
set -euo pipefail
bin="$RUNNER_TEMP/tool-intake/bin"
mkdir -p "$bin"
case "$INSTALL" in
release)
  v=$VERSION
  if [ -z "$v" ]; then
    case "$ACTION_REF" in
      v[0-9]*) v=$ACTION_REF ;;
      *) echo "::error::set the action's 'version' input (for example v0.1.0) when the action is pinned by commit"; exit 1 ;;
    esac
  fi
  if ! [[ "$v" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
    echo "::error::version $v is not a release tag"; exit 1
  fi
  base="https://github.com/1337-llama/tool-intake/releases/download/$v"
  archive="intake_${v#v}_linux_amd64.tar.gz"
  work=$(mktemp -d)
  for f in checksums.txt checksums.txt.sigstore.json "$archive"; do
    curl -fsSL --retry 3 -o "$work/$f" "$base/$f"
  done
  cosign verify-blob --bundle "$work/checksums.txt.sigstore.json" \
    --certificate-identity "https://github.com/1337-llama/Tool-Intake/.github/workflows/release.yml@refs/tags/$v" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$work/checksums.txt"
  (cd "$work" && sha256sum --ignore-missing -c checksums.txt | grep -qx "$archive: OK")
  tar -xzf "$work/$archive" -C "$work" intake
  install -m 0755 "$work/intake" "$bin/intake"
  rm -rf "$work"
  REQUIRE_COSIGN=1 "$GITHUB_ACTION_PATH/tools/verify-bulwark.sh" "$bin"
  ;;
source)
  REQUIRE_COSIGN=${REQUIRE_COSIGN:-0} make -C "$GITHUB_ACTION_PATH" image bulwark
  (cd "$GITHUB_ACTION_PATH" && go build -trimpath -o "$bin/intake" ./cmd/intake)
  install -m 0755 "$GITHUB_ACTION_PATH/bin/linux-amd64/bulwark" "$bin/bulwark"
  echo "INTAKE_TOOLS_IMAGE=intake-tools:dev" >> "$GITHUB_ENV"
  ;;
*)
  echo "::error::install must be release or source"; exit 1 ;;
esac
echo "$bin" >> "$GITHUB_PATH"
"$bin/intake" version
