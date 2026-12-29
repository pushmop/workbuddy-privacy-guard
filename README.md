# workbuddy-privacy-guard

**[中文文档 (README.zh-CN.md)](./README.zh-CN.md)**

[![CI](https://github.com/pushmop/workbuddy-privacy-guard/actions/workflows/test.yml/badge.svg)](https://github.com/pushmop/workbuddy-privacy-guard/actions/workflows/test.yml)
[![Release](https://img.shields.io/github/v/release/pushmop/workbuddy-privacy-guard)](https://github.com/pushmop/workbuddy-privacy-guard/releases/latest)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Platform](https://img.shields.io/badge/platform-Windows%20PS%205.1%2B%20%7C%20macOS-informational.svg)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)

Zero-binary-modification privacy audit and reversible NTFS ACL telemetry guard for Tencent WorkBuddy Desktop (Windows-first PowerShell 5.1+, plus macOS companion script and multi-proxy rule packs).

![Before vs After Comparison](./assets/before-after.png)

> **Legal & Scope Notice**: This project **does not** distribute modified vendor binaries, **does not** spoof device fingerprints, and **does not** bypass authentication, licensing, or billing checks. It only helps users inspect and manage local filesystem permissions, local caches, and outbound network rules on machines they own.

---

## Why NTFS ACL Instead of Patching / Fake DLLs?

| Approach | Binary Modified? | AV False Positives | Copyright / DMCA Risk | Reversible? | Hash & Signature |
|---|---|---|---|---|---|
| Replace DLL with stub | Yes | High (Defender/AV flags unsigned stubs) | High | Manual backup | Broken |
| Patch `app.asar` / `.exe` | Yes | Medium | High | Hard | Breaks every update |
| **NTFS Deny ACL (`*S-1-1-0:(RX)`)** | **No (0 bytes changed)** | **None (pure PowerShell)** | **None (OS permission API)** | **Instant (`restore`)** | **Untouched** |

![How Zero-Binary-Modification Hardening Works](./assets/architecture.png)

### Verified Fail-Open Behavior (WorkBuddy v5.13.2)

1. **TuringShield (`turing_sdk.node` + `TuringShieldSDK.dll`)**
   - `native\turing-sdk\index.cjs` wraps `require('./build/Release/turing_sdk.node')` in `try/catch`.
   - When the OS denies read/execute (`icacls /deny *S-1-1-0:(RX)`), `isSupported()` returns `false`.
   - In live Windows v5.13.2 launch verification, `TuringShieldSDK.dll` is **never loaded**, `%LOCALAPPDATA%\TuringShield` receives **0 new writes**, and `TuringSdk` only emits a harmless `0ms` in-memory backoff warning (`durationMs: 0`) without scanning disk/registry or making network requests.
2. **QIMEI (`qimei.dll` + `qimei.node`)**
   - `main/qimei-helper.js` loads `qimei.dll` via `koffi.load(dllPath)` in an isolated child process.
   - On `Access denied`, it prints `{"ok":false,"error":"Failed to load shared library: ..."}` and exits cleanly with **exit code 0** (no `GetIpNetTable` ARP neighbor scan).

---

## Real Live Verification Evidence (Anonymized)

### 1. Windows Live Cold Launch & Node v22 Fail-Open (`wb-guard.ps1 harden -AclOnly -SkipClean`)

```text
# Direct Node v22 check against WorkBuddy's real wrappers
> node -e "const sdk = require('...\\turing-sdk\\index.cjs'); console.log({isSupported: sdk.isSupported(), loadError: sdk.getLoadError()});"
{"isSupported":false,"loadError":"Access is denied.\r\n\\\\?\\...\\turing_sdk.node"}

> node "...\\main\\qimei-helper.js"
{"ok":false,"error":"Failed to load shared library: Access is denied."}
QIMEI_EXIT=0

# Real WorkBuddy v5.13.2 cold startup (main.log, anonymized)
[StartupPerfCollector] startup.perf: type=cold total=2859.01ms firstInteractive=2859.01ms marks=70
[TuringSdk] background device token refresh failed {"reason":"startup","message":"Unable to load Turing SDK native binding: Access is denied. ...\\turing_sdk.node","durationMs":1}
[TuringSdk] background device token refresh failed {"reason":"retry","message":"Unable to load Turing SDK native binding: Access is denied. ...\\turing_sdk.node","durationMs":0}
```

### 2. macOS Shadowrocket Rule Verification (`rules/shadowrocket.sgmodule`)

```text
$ for url in https://tdid.m.qq.com/tmf https://snowflake.qq.com/ https://galileotelemetry.tencent.com/; do
    curl -sS -o /dev/null -w "$url -> http_code=%{http_code} exit=" --max-time 4 "$url"; echo $?
  done
curl: (35) LibreSSL SSL_connect: SSL_ERROR_SYSCALL in connection to tdid.m.qq.com:443
https://tdid.m.qq.com/tmf -> http_code=000 exit=35
curl: (35) LibreSSL SSL_connect: SSL_ERROR_SYSCALL in connection to snowflake.qq.com:443
https://snowflake.qq.com/ -> http_code=000 exit=35
curl: (35) LibreSSL SSL_connect: SSL_ERROR_SYSCALL in connection to galileotelemetry.tencent.com:443
https://galileotelemetry.tencent.com/ -> http_code=000 exit=35
```

---

## Quick Start (Windows PowerShell 5.1+)

No dependencies, no installer, no compiled binaries.

> **No Git?** Download `workbuddy-privacy-guard-v0.1.0.zip` directly from [Releases](https://github.com/pushmop/workbuddy-privacy-guard/releases/latest), extract it, and run `.\wb-guard.ps1 audit`.

```powershell
# 1. Read-only audit (no Admin required)
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 audit

# 2. Preview changes safely (dry run)
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 harden -DryRun

# 3. Apply protection (Run PowerShell as Administrator)
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 harden

# 3b. ACL-only mode (do not touch caches, hosts, or firewall)
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 harden -AclOnly -SkipClean

# 4. Export proxy rule packs (Shadowrocket / Clash / Mihomo / AdGuard Home / Hosts)
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 export-rules -OutputDir .\rules

# 5. Optional: auto-reapply ACLs on logon / daily after client auto-updates
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 guard-task

# 6. Full one-click rollback
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 restore
```

---

## Audit Demo (Anonymized Real Output)

![Audit Demo Screenshot](./assets/audit-demo.png)

---

## Important Pitfalls & Safety Notes

### 1. Proxy Bypass Pitfall (`hosts` Alone Is NOT Enough!)
If you run **Shadowrocket, Clash / Mihomo, Surge, or any TUN / fake-ip proxy**, domain lookups are intercepted by the proxy core and **the system `hosts` file is bypassed**. Always import the matching file from `rules/`:
- `rules/shadowrocket.sgmodule` (Shadowrocket)
- `rules/clash-mihomo.yaml` (Clash / Mihomo `rule-provider`)
- `rules/adguard-home.txt` (AdGuard Home custom filters)
- `rules/hosts.txt` (fallback when proxy is off)

Blocked endpoints (8 total):
- **Fingerprint SDK**: `tdid.m.qq.com`, `snowflake.qq.com`, `turingminipro.sparta.html5.qq.com`, `secureserver213.sparta.html5.qq.com`
- **Accompanying Telemetry**: `galileotelemetry.tencent.com`, `trace.inlong.qq.com`, `oth.eve.mdt.qq.com`, `beacon.qq.com`

### 2. Shared Cache Safety (`QQLive` / `QQ` / `WeChat`)
`C:\ProgramData\Tencent\qimei` may be shared with other Tencent desktop apps (e.g. QQLive). By default, `wb-guard.ps1 harden` **leaves it untouched** and warns you if co-existing Tencent apps are found. Pass `-IncludeQimeiCache` only if you understand the trade-off.

### 3. Locale-Independent ACLs
The tool uses the universal Everyone SID (`*S-1-1-0`) rather than localized group names, so it works identically on English, Chinese, Japanese, or other Windows editions.

### 4. Known Limitations
- **Server-side anti-abuse endpoints**: Features that require a server-validated `device-token` (such as `/billing/meter/daily-checkin`) may be declined by the server when TuringShield is disabled.
- **Auto-updates**: When WorkBuddy downloads a new `versions\<ver>\` directory, new binaries will have default ACLs until `harden` runs again (use `guard-task` to automate).
- **Firewall rules**: Windows Defender Firewall blocks IP addresses rather than domain names, so the created rule is a DNS snapshot; domain-level proxy rules in `rules/` are strongly recommended.

---

## macOS Companion

A companion script is included at `macos/wb-guard-mac.sh` (`audit | harden | restore`):

```bash
bash macos/wb-guard-mac.sh audit
sudo bash macos/wb-guard-mac.sh harden
sudo bash macos/wb-guard-mac.sh restore
```

> Note: On macOS, changing file modes (`chmod 000`) inside `/Applications/WorkBuddy.app` may invalidate code-signature seal checks or trigger TCC re-prompts on some OS versions. If you prefer zero `.app` changes on macOS, import `rules/shadowrocket.sgmodule` / `rules/clash-mihomo.yaml` or switch to the `codebuddy` CLI (which does not bundle TuringShield or QIMEI native SDKs).

---

## Running Tests

```powershell
# Windows (PowerShell 5.1+) — 35/35 passed
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\win\Run-Tests.ps1
```

```bash
# macOS / Linux — 11/11 passed
bash tests/macos/test_mac_guard.sh
```

---

## Architecture

- `wb-guard.ps1` — thin CLI orchestration entrypoint
- `src/win/Contracts.ps1` — configuration contracts, domain/path lists, strict validators, state I/O
- `src/win/Discovery.ps1` — registry + fixed-drive install discovery, binary hashing, streaming log parser, co-existing app detection
- `src/win/AclGuard.ps1` — locale-independent NTFS ACL protect/restore engine (`icacls *S-1-1-0`)
- `src/win/NetworkGuard.ps1` — idempotent hosts block manager, snapshot firewall rule, multi-format proxy rule exporter
- `src/win/TaskGuard.ps1` — optional auto-reapply scheduled task
- `src/win/Reporter.ps1` — human-readable ASCII and `-Json` report renderer
- `macos/wb-guard-mac.sh` — macOS companion script
- `rules/` — ready-to-import Shadowrocket, Clash/Mihomo, AdGuard Home, and Hosts rule files
- `assets/` — Retina verification visuals (`before-after.png`, `architecture.png`, `audit-demo.png`)

---

## License

[MIT](./LICENSE)
