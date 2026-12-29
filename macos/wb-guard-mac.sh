#!/usr/bin/env bash
set -euo pipefail

# workbuddy-privacy-guard (macOS companion)
# Supports: audit | harden | restore

APP_PATH="/Applications/WorkBuddy.app"
HOSTS_PATH="/etc/hosts"
LOG_PATH="${HOME}/.workbuddy/logs/main.log"
QIMEI_DIR="${HOME}/Library/Application Support/com.tencent.workbuddy.mac/Documents/.qimei"
PLIST_PATH="${HOME}/Library/Preferences/com.tencent.workbuddy.mac.plist"
SKIP_HOSTS=0
DRY_RUN=0

BEGIN_MARKER="# BEGIN workbuddy-privacy-guard"
END_MARKER="# END workbuddy-privacy-guard"

DOMAINS=(
  "tdid.m.qq.com"
  "snowflake.qq.com"
  "turingminipro.sparta.html5.qq.com"
  "secureserver213.sparta.html5.qq.com"
  "galileotelemetry.tencent.com"
  "trace.inlong.qq.com"
  "oth.eve.mdt.qq.com"
  "beacon.qq.com"
)

usage() {
  cat <<'EOF'
Usage: wb-guard-mac.sh <audit|harden|restore> [options]

Options:
  --app-path <path>     Override WorkBuddy.app path (default: /Applications/WorkBuddy.app)
  --hosts-path <path>   Override hosts file path (default: /etc/hosts)
  --log-path <path>     Override main.log path (default: ~/.workbuddy/logs/main.log)
  --qimei-dir <path>    Override .qimei directory path
  --plist-path <path>   Override macOS preferences plist path
  --skip-hosts          Do not modify hosts file
  --dry-run             Preview changes without mutating files
  -h, --help            Show this help message
EOF
}

if [[ $# -lt 1 ]]; then
  usage
  exit 1
fi

COMMAND="$1"
shift

case "${COMMAND}" in
  -h|--help)
    usage
    exit 0
    ;;
  audit|harden|restore)
    ;;
  *)
    echo "Error: Unsupported command '${COMMAND}'. Expected audit, harden, or restore." >&2
    exit 1
    ;;
esac

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app-path)
      APP_PATH="${2:?Missing value for --app-path}"
      shift 2
      ;;
    --hosts-path)
      HOSTS_PATH="${2:?Missing value for --hosts-path}"
      shift 2
      ;;
    --log-path)
      LOG_PATH="${2:?Missing value for --log-path}"
      shift 2
      ;;
    --qimei-dir)
      QIMEI_DIR="${2:?Missing value for --qimei-dir}"
      shift 2
      ;;
    --plist-path)
      PLIST_PATH="${2:?Missing value for --plist-path}"
      shift 2
      ;;
    --skip-hosts)
      SKIP_HOSTS=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown option '$1'" >&2
      exit 1
      ;;
  esac
done

TURING_NODE="${APP_PATH}/Contents/Resources/app.asar.unpacked/native/turing-sdk/build/Release/turing_sdk.node"
QIMEI_NODE="${APP_PATH}/Contents/Resources/app.asar.unpacked/node_modules/@tencent/qimei-node/build/Release/qimei.node"

get_mode_octal() {
  local target="$1"
  stat -f "%Lp" "${target}" 2>/dev/null || stat -c "%a" "${target}" 2>/dev/null || echo "unknown"
}

check_hosts_count() {
  if [[ ! -f "${HOSTS_PATH}" ]]; then
    echo "0"
    return
  fi
  local matched=0
  local d
  for d in "${DOMAINS[@]}"; do
    if grep -Eq "^[[:space:]]*0\.0\.0\.0[[:space:]]+${d//./\\.}[[:space:]]*$" "${HOSTS_PATH}"; then
      matched=$((matched + 1))
    fi
  done
  echo "${matched}"
}

strip_managed_block() {
  local src="$1"
  local dst="$2"
  awk -v begin="${BEGIN_MARKER}" -v end="${END_MARKER}" '
    $0 == begin { skip = 1; next }
    skip && $0 == end { skip = 0; next }
    !skip { print }
  ' "${src}" > "${dst}"
}

run_audit() {
  echo ""
  echo "=== workbuddy-privacy-guard (macOS) | AUDIT ==="
  echo "App path: ${APP_PATH}"
  if [[ ! -d "${APP_PATH}" ]]; then
    echo "  Status: WorkBuddy.app not found at ${APP_PATH}"
  fi

  echo ""
  echo "[1] Embedded Native Fingerprint Modules"
  local bin mode status
  for bin in "${TURING_NODE}" "${QIMEI_NODE}"; do
    if [[ -e "${bin}" ]]; then
      mode="$(get_mode_octal "${bin}")"
      if [[ "${mode}" == "0" || "${mode}" == "000" ]]; then
        status="PROTECTED"
      else
        status="ACTIVE"
      fi
      echo "  [${status}] mode=${mode} | ${bin}"
    else
      echo "  [ABSENT]    ${bin}"
    fi
  done

  echo ""
  echo "[2] Local Persistence"
  if [[ -d "${QIMEI_DIR}" ]]; then
    local qcount
    qcount="$(find "${QIMEI_DIR}" -type f 2>/dev/null | wc -l | tr -d ' ')"
    echo "  - .qimei dir : PRESENT (files=${qcount}) | ${QIMEI_DIR}"
  else
    echo "  - .qimei dir : ABSENT | ${QIMEI_DIR}"
  fi

  if [[ -f "${PLIST_PATH}" ]]; then
    local pcount
    pcount="$(defaults read "${PLIST_PATH}" 2>/dev/null | grep -c 'TuringShield' || true)"
    echo "  - plist keys : PRESENT (TuringShield entries=${pcount}) | ${PLIST_PATH}"
  else
    echo "  - plist keys : ABSENT | ${PLIST_PATH}"
  fi

  echo ""
  echo "[3] Telemetry Log Activity"
  if [[ -f "${LOG_PATH}" ]]; then
    local turing_cnt qimei_cnt last_line
    turing_cnt="$(grep -cE 'device token refresh ready|device token ready' "${LOG_PATH}" || true)"
    qimei_cnt="$(grep -cE '\[QimeiDetector\]|\[QimeiFork\]|qimei36' "${LOG_PATH}" || true)"
    last_line="$(grep -E 'device token refresh ready|device token ready' "${LOG_PATH}" | tail -n 1 || true)"
    echo "  - TuringSdk refreshes : total=${turing_cnt}"
    echo "  - QIMEI hits          : total=${qimei_cnt}"
    if [[ -n "${last_line}" ]]; then
      echo "  - Latest Turing event : ${last_line:0:140}"
    fi
  else
    echo "  - Log not found: ${LOG_PATH}"
  fi

  echo ""
  echo "[4] Hosts Block"
  local hcount
  hcount="$(check_hosts_count)"
  echo "  - Matched domains: ${hcount}/${#DOMAINS[@]} (${HOSTS_PATH})"
  echo "  - Proxy reminder : Shadowrocket/Clash TUN bypasses /etc/hosts!"
  echo "                     Import rules/shadowrocket.sgmodule or rules/clash-mihomo.yaml."
  echo ""
}

update_hosts_add() {
  local tmp_file
  tmp_file="$(mktemp)"
  if [[ -f "${HOSTS_PATH}" ]]; then
    strip_managed_block "${HOSTS_PATH}" "${tmp_file}"
  fi
  {
    if [[ -s "${tmp_file}" ]]; then
      echo ""
    fi
    echo "${BEGIN_MARKER}"
    local d
    for d in "${DOMAINS[@]}"; do
      echo "0.0.0.0 ${d}"
    done
    echo "${END_MARKER}"
  } >> "${tmp_file}"
  cat "${tmp_file}" > "${HOSTS_PATH}"
  rm -f "${tmp_file}"
}

update_hosts_remove() {
  if [[ ! -f "${HOSTS_PATH}" ]]; then
    return
  fi
  local tmp_file
  tmp_file="$(mktemp)"
  strip_managed_block "${HOSTS_PATH}" "${tmp_file}"
  cat "${tmp_file}" > "${HOSTS_PATH}"
  rm -f "${tmp_file}"
}

run_harden() {
  echo ""
  echo "=== workbuddy-privacy-guard (macOS) | HARDEN$([[ ${DRY_RUN} -eq 1 ]] && echo ' (DRY-RUN)') ==="
  local bin
  for bin in "${TURING_NODE}" "${QIMEI_NODE}"; do
    if [[ ! -e "${bin}" ]]; then
      echo "  [ABSENT] ${bin}"
      continue
    fi
    if [[ ${DRY_RUN} -eq 1 ]]; then
      echo "  [WOULD CHMOD 000] ${bin}"
    else
      chmod 000 "${bin}"
      echo "  [PROTECTED] mode=000 | ${bin}"
    fi
  done

  if [[ ${SKIP_HOSTS} -eq 0 ]]; then
    if [[ ${DRY_RUN} -eq 1 ]]; then
      echo "  [WOULD UPDATE HOSTS] ${HOSTS_PATH}"
    else
      update_hosts_add
      echo "  [HOSTS UPDATED] ${HOSTS_PATH} (${#DOMAINS[@]} domains)"
    fi
  fi

  echo ""
  echo "Note: Modifying permissions inside WorkBuddy.app may invalidate code-signature seal checks"
  echo "      or trigger TCC re-prompts on some macOS versions. Rollback with: wb-guard-mac.sh restore"
  echo "Reminder: Shadowrocket/Clash TUN bypasses /etc/hosts; import rules/shadowrocket.sgmodule."
  echo ""
}

run_restore() {
  echo ""
  echo "=== workbuddy-privacy-guard (macOS) | RESTORE$([[ ${DRY_RUN} -eq 1 ]] && echo ' (DRY-RUN)') ==="
  local bin
  for bin in "${TURING_NODE}" "${QIMEI_NODE}"; do
    if [[ ! -e "${bin}" ]]; then
      echo "  [ABSENT] ${bin}"
      continue
    fi
    if [[ ${DRY_RUN} -eq 1 ]]; then
      echo "  [WOULD CHMOD 755] ${bin}"
    else
      chmod 755 "${bin}"
      echo "  [RESTORED] mode=755 | ${bin}"
    fi
  done

  if [[ ${SKIP_HOSTS} -eq 0 ]]; then
    if [[ ${DRY_RUN} -eq 1 ]]; then
      echo "  [WOULD CLEAN HOSTS] ${HOSTS_PATH}"
    else
      update_hosts_remove
      echo "  [HOSTS CLEANED] ${HOSTS_PATH}"
    fi
  fi
  echo ""
}

case "${COMMAND}" in
  audit)   run_audit ;;
  harden)  run_harden ;;
  restore) run_restore ;;
esac
