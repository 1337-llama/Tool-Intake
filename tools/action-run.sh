#!/usr/bin/env bash
# Check step of action.yml (spec 012 AC-5, AC-6). Inputs arrive in the
# environment, never interpolated into the script. Exit 3 on block, after
# the report is in the job summary.
set -uo pipefail
out="$RUNNER_TEMP/tool-intake/run"
rm -rf "$out"
args=(check "$SUBJECT" --out "$out" --catalog "$CATALOG")
if [ -n "$SCRIPT" ]; then
  args+=(--script "$SCRIPT")
fi
intake "${args[@]}"
code=$?
verdict=""
if [ -f "$out/report.json" ]; then
  verdict=$(jq -r .verdict "$out/report.json")
  {
    echo "verdict=$verdict"
    echo "report=$out/report.md"
    echo "run-dir=$out"
  } >> "$GITHUB_OUTPUT"
  # report.md escapes untrusted text for Markdown and terminals (NFR-008).
  cat "$out/report.md" >> "$GITHUB_STEP_SUMMARY"
fi
case $code in
0)
  if [ "$PUBLISH" != true ]; then
    exit 0
  fi
  case "$SUBJECT" in
    dir:*) echo "::notice::dir: subjects are not published to a catalog"; exit 0 ;;
  esac
  pub=$(intake publish "$out" --catalog "$CATALOG") || exit $?
  dest=$(printf '%s\n' "$pub" | sed -n '1s/^wrote //p')
  echo "version-dir=$dest" >> "$GITHUB_OUTPUT"
  printf '\nPublished to `%s` in the catalog working tree; open a pull request to approve it.\n' "$dest" >> "$GITHUB_STEP_SUMMARY"
  ;;
3)
  echo "::error::Tool Intake verdict: block. The report is in the job summary."
  exit 3
  ;;
*)
  exit "$code"
  ;;
esac
