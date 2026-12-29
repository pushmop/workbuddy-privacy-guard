#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
GUARD="${REPO_ROOT}/macos/wb-guard-mac.sh"

TMPDIR_TEST="$(mktemp -d)"
trap 'chmod -R u+rwX "${TMPDIR_TEST}" 2>/dev/null || true; rm -rf "${TMPDIR_TEST}"' EXIT

APP="${TMPDIR_TEST}/WorkBuddy.app"
TURING_DIR="${APP}/Contents/Resources/app.asar.unpacked/native/turing-sdk/build/Release"
QIMEI_DIR="${APP}/Contents/Resources/app.asar.unpacked/node_modules/@tencent/qimei-node/build/Release"
mkdir -p "${TURING_DIR}" "${QIMEI_DIR}" "${TMPDIR_TEST}/qimei-cache"
echo "stub-turing" > "${TURING_DIR}/turing_sdk.node"
echo "stub-qimei" > "${QIMEI_DIR}/qimei.node"
chmod 755 "${TURING_DIR}/turing_sdk.node" "${QIMEI_DIR}/qimei.node"
printf '127.0.0.1 localhost\n192.0.2.1 example.invalid\n' > "${TMPDIR_TEST}/hosts"
cat > "${TMPDIR_TEST}/main.log" <<'EOF'
{"timestamp":"2026-12-29T10:00:00Z","scope":"turing-sdk","message":["[TuringSdk] background device token refresh ready"]}
{"timestamp":"2026-12-29T10:05:00Z","scope":"qimei","message":["[QimeiDetector] getCached hit from file"]}
EOF

PASS=0
FAIL=0

assert_contains() {
  local haystack="$1"
  local needle="$2"
  local msg="$3"
  if [[ "${haystack}" == *"${needle}"* ]]; then
    echo "  [PASS] ${msg}"
    PASS=$((PASS + 1))
  else
    echo "  [FAIL] ${msg} (missing: ${needle})"
    FAIL=$((FAIL + 1))
  fi
}

chmod +x "${GUARD}"

OUT_AUDIT="$("${GUARD}" audit --app-path "${APP}" --hosts-path "${TMPDIR_TEST}/hosts" --log-path "${TMPDIR_TEST}/main.log" --qimei-dir "${TMPDIR_TEST}/qimei-cache" --plist-path "${TMPDIR_TEST}/none.plist")"
assert_contains "${OUT_AUDIT}" "[ACTIVE]" "audit detects active native modules"
assert_contains "${OUT_AUDIT}" "total=1" "audit counts TuringSdk refresh log entry"
assert_contains "${OUT_AUDIT}" "0/8" "audit reports 0/8 hosts initially"

"${GUARD}" harden --app-path "${APP}" --hosts-path "${TMPDIR_TEST}/hosts" --log-path "${TMPDIR_TEST}/main.log" --qimei-dir "${TMPDIR_TEST}/qimei-cache" --plist-path "${TMPDIR_TEST}/none.plist" >/dev/null
"${GUARD}" harden --app-path "${APP}" --hosts-path "${TMPDIR_TEST}/hosts" --log-path "${TMPDIR_TEST}/main.log" --qimei-dir "${TMPDIR_TEST}/qimei-cache" --plist-path "${TMPDIR_TEST}/none.plist" >/dev/null

MODE_T="$(stat -f "%Lp" "${TURING_DIR}/turing_sdk.node" 2>/dev/null || stat -c "%a" "${TURING_DIR}/turing_sdk.node")"
MODE_Q="$(stat -f "%Lp" "${QIMEI_DIR}/qimei.node" 2>/dev/null || stat -c "%a" "${QIMEI_DIR}/qimei.node")"
assert_contains "${MODE_T}" "0" "harden sets turing_sdk.node to 000"
assert_contains "${MODE_Q}" "0" "harden sets qimei.node to 000"

BEGIN_COUNT="$(grep -c '# BEGIN workbuddy-privacy-guard' "${TMPDIR_TEST}/hosts")"
assert_contains "${BEGIN_COUNT}" "1" "double harden does not duplicate hosts block"

OUT_AFTER="$("${GUARD}" audit --app-path "${APP}" --hosts-path "${TMPDIR_TEST}/hosts" --log-path "${TMPDIR_TEST}/main.log" --qimei-dir "${TMPDIR_TEST}/qimei-cache" --plist-path "${TMPDIR_TEST}/none.plist")"
assert_contains "${OUT_AFTER}" "[PROTECTED]" "audit detects protected modules after harden"
assert_contains "${OUT_AFTER}" "8/8" "audit reports 8/8 hosts active"

"${GUARD}" restore --app-path "${APP}" --hosts-path "${TMPDIR_TEST}/hosts" --log-path "${TMPDIR_TEST}/main.log" --qimei-dir "${TMPDIR_TEST}/qimei-cache" --plist-path "${TMPDIR_TEST}/none.plist" >/dev/null
MODE_T_R="$(stat -f "%Lp" "${TURING_DIR}/turing_sdk.node" 2>/dev/null || stat -c "%a" "${TURING_DIR}/turing_sdk.node")"
assert_contains "${MODE_T_R}" "755" "restore sets turing_sdk.node back to 755"
HOSTS_AFTER="$(cat "${TMPDIR_TEST}/hosts")"
assert_contains "${HOSTS_AFTER}" "192.0.2.1 example.invalid" "restore preserves unrelated host entry"
if grep -q '# BEGIN workbuddy-privacy-guard' "${TMPDIR_TEST}/hosts"; then
  echo "  [FAIL] restore left managed marker in hosts"
  FAIL=$((FAIL + 1))
else
  echo "  [PASS] restore removed managed marker from hosts"
  PASS=$((PASS + 1))
fi

echo ""
echo "MAC TEST SUMMARY: passed=${PASS} failed=${FAIL}"
if [[ ${FAIL} -gt 0 ]]; then
  exit 1
fi
