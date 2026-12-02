#!/usr/bin/env bash
# mayhem/test.sh — runs the known-answer selftest built by mayhem/build.sh (upstream ships no unit
# tests). The selftest builds well-formed NSP / XCI / RomFS / NCZ images and asserts the exact names,
# offsets and sizes sphaira's parsers return, plus the error codes for malformed input.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

EXPECTED=(nsp_roundtrip nsp_rejects_bad_input xci_root_and_secure xci_with_key_area romfs_lookup_and_list ncz_block_reader)
RUNNER="$SRC/out/test/sphaira_selftest"
if [ ! -x "$RUNNER" ]; then
  echo "test.sh: $RUNNER missing — run mayhem/build.sh first" >&2
  emit_ctrf sphaira-selftest 0 "${#EXPECTED[@]}"
  exit 1
fi

out="$("$RUNNER" 2>&1)"; rc=$?
echo "$out"
passed=0; failed=0
for t in "${EXPECTED[@]}"; do
  if grep -qx "PASS $t" <<<"$out"; then passed=$((passed+1)); else echo "test.sh: $t did not pass" >&2; failed=$((failed+1)); fi
done
# A non-zero runner exit with every expected PASS present still counts as a failure.
if [ "$rc" -ne 0 ] && [ "$failed" -eq 0 ]; then failed=1; fi
emit_ctrf sphaira-selftest "$passed" "$failed"
