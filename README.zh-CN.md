# workbuddy-privacy-guard

**[English README (README.md)](./README.md)**

[![CI](https://github.com/pushmop/workbuddy-privacy-guard/actions/workflows/test.yml/badge.svg)](https://github.com/pushmop/workbuddy-privacy-guard/actions/workflows/test.yml)
[![Release](https://img.shields.io/github/v/release/pushmop/workbuddy-privacy-guard)](https://github.com/pushmop/workbuddy-privacy-guard/releases/latest)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Platform](https://img.shields.io/badge/platform-Windows%20PS%205.1%2B%20%7C%20macOS-informational.svg)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)

面向腾讯 WorkBuddy 桌面端的**零二进制修改、完全可逆**隐私体检与 NTFS ACL 遥测阻断工具（Windows PowerShell 5.1+ 主推，附 macOS 伴生脚本及多代理平台规则包）。

![加固前后效果对比](./assets/before-after.png)

> **合规与边界声明**：本项目**不分发**任何修改后的原厂二进制文件，**不伪造**设备指纹，**不绕过**登录鉴权、计费或付费墙。它仅用于帮助用户在**自己拥有的设备**上体检并管理本地文件权限、缓存目录与出站网络规则。

---

## 为什么选择 NTFS ACL，而不是改 DLL / 打二进制补丁？

| 方案 | 是否改动原厂文件 | 杀毒误报风险 | 版权 / DMCA 风险 | 可逆性 | 文件哈希与签名 |
|---|---|---|---|---|---|
| 替换空桩假 DLL | 是 | 极高（自编译 DLL 易被报木马） | 高 | 需手动备份 | 全部破坏 |
| 修改 `app.asar` / `.exe` | 是 | 中 | 高 | 难 | 每次更新失效 |
| **NTFS Deny ACL (`*S-1-1-0:(RX)`)** | **否（0 字节改动）** | **0（纯透明 PowerShell）** | **0（系统原生权限控制）** | **一键还原 (`restore`)** | **完好保留** |

![零修改内核 ACL 断腿原理图](./assets/architecture.png)

### 已实测验证的 Fail-Open 机制（WorkBuddy v5.13.2）

1. **TuringShield（`turing_sdk.node` + `TuringShieldSDK.dll`）**
   - `native\turing-sdk\index.cjs` 将 `require('./build/Release/turing_sdk.node')` 包裹在 `try/catch` 中；
   - 当内核因 `icacls /deny *S-1-1-0:(RX)` 拒绝读取/执行时，`isSupported()` 直接返回 `false`；
   - 真机冷启动验证中，`TuringShieldSDK.dll` **不会被加载**，`%LOCALAPPDATA%\TuringShield` **零新增写入**，`TuringSdk` 仅产生无害的 `0ms` 纯内存退避告警日志（`durationMs: 0`），不会扫盘、读注册表或发包上报。
2. **QIMEI（`qimei.dll` + `qimei.node`）**
   - `main/qimei-helper.js` 在独立子进程通过 `koffi.load(dllPath)` 加载 `qimei.dll`；
   - 遇到拒绝访问后输出 `{"ok":false,"error":"Failed to load shared library: 拒绝访问。"}` 并以 **退出码 0** 干净退出（不触发 `GetIpNetTable` 局域网 ARP 邻居扫描）。

---

## 真机实测证据（已脱敏）

### 1. Windows 桌面端冷启动 & Node v22 Fail-Open 验证

```text
# 直接使用 WorkBuddy 自带 Node v22 验证原生加载封装
> node -e "const sdk = require('...\\turing-sdk\\index.cjs'); console.log({isSupported: sdk.isSupported(), loadError: sdk.getLoadError()});"
{"isSupported":false,"loadError":"Access is denied.\r\n\\\\?\\...\\turing_sdk.node"}

> node "...\\main\\qimei-helper.js"
{"ok":false,"error":"Failed to load shared library: 拒绝访问。"}
QIMEI_EXIT=0

# WorkBuddy v5.13.2 真实冷启动日志（main.log，已脱敏）
[StartupPerfCollector] startup.perf: type=cold total=2859.01ms firstInteractive=2859.01ms marks=70
[TuringSdk] background device token refresh failed {"reason":"startup","message":"Unable to load Turing SDK native binding: Access is denied. ...\\turing_sdk.node","durationMs":1}
[TuringSdk] background device token refresh failed {"reason":"retry","message":"Unable to load Turing SDK native binding: Access is denied. ...\\turing_sdk.node","durationMs":0}
```

### 2. macOS 小火箭（Shadowrocket）规则拦截验证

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

## 快速开始（Windows PowerShell 5.1+）

零外部依赖、零安装、零编译黑盒二进制，源码可直接审阅。

> **免 `git clone` 下载**：不想装 Git 的用户可直接前往 [Releases](https://github.com/pushmop/workbuddy-privacy-guard/releases/latest) 下载 `workbuddy-privacy-guard-v0.1.0.zip`，解压后直接运行 `.\wb-guard.ps1 audit`。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 audit
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 harden -DryRun
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 harden
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 harden -AclOnly -SkipClean
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 export-rules -OutputDir .\rules
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 guard-task
powershell -NoProfile -ExecutionPolicy Bypass -File .\wb-guard.ps1 restore
```

命令说明：
- `audit`：只读体检（无需管理员权限），扫描所有安装路径与历史旧版、计算指纹文件状态、统计 `main.log` 刷新次数、检测同机腾讯应用与网络拦截状态；
- `harden`：执行无损加固（需管理员 PowerShell），默认含 NTFS ACL 断腿 + 清理/锁定 `TuringShield` 与 `TDSData` + 写入 hosts 与防火墙快照规则；加 `-AclOnly -SkipClean` 仅执行文件 ACL 断腿；
- `export-rules`：导出 Shadowrocket / Clash(Mihomo) / AdGuard Home / Hosts 四套拦截规则；
- `guard-task`：可选注册计划任务（登录时及每日 09:00 自动补打 ACL），防客户端自动更新在 `versions\<新版本>\` 释放新 DLL 导致失效；
- `restore`：一键无损还原所有文件 ACL、目录写锁、hosts 受管区块、防火墙规则与计划任务。

---

## 体检输出截图（已脱敏）

![只读体检截图](./assets/audit-demo.png)

---

## 常见避坑与安全说明

### 1. 代理软件绕过 `hosts` 的坑
只要你开启了 **Shadowrocket、Clash / Mihomo、Surge 等 TUN / fake-ip 代理**，域名解析会被代理内核接管，**单改系统 `hosts` 会被绕过**！请务必导入 `rules/` 下的对应规则：
- `rules/shadowrocket.sgmodule`（Shadowrocket 本地模块）
- `rules/clash-mihomo.yaml`（Clash / Mihomo 规则集）
- `rules/adguard-home.txt`（AdGuard Home 自定义过滤）
- `rules/hosts.txt`（未开代理时的系统兜底）

拦截的 8 个域名：
- **指纹 SDK**：`tdid.m.qq.com`、`snowflake.qq.com`、`turingminipro.sparta.html5.qq.com`、`secureserver213.sparta.html5.qq.com`
- **伴生遥测**：`galileotelemetry.tencent.com`、`trace.inlong.qq.com`、`oth.eve.mdt.qq.com`、`beacon.qq.com`

### 2. 防误伤同机腾讯软件（`QQLive` / `QQ` / `WeChat`）
`C:\ProgramData\Tencent\qimei` 可能与腾讯视频、QQ、微信共用。默认模式下本工具**不会清理或锁定该目录**，并在检测到同机存在相关应用时主动提示；只有显式传入 `-IncludeQimeiCache` 才会处理。

### 3. 跨语言 Windows 兼容
ACL 操作一律使用全局唯一 SID **`*S-1-1-0`**（而非本地化组名 `"Everyone"`），在中文、英文、日文等任意语言 Windows 上均可稳定执行。

### 4. 已知局限
- 依赖服务端设备票据的风控接口（如每日签到 `/billing/meter/daily-checkin`）在禁用 TuringShield 后可能被服务端拒绝；
- 客户端自动更新会创建新的 `versions\<ver>\` 目录，可通过 `guard-task` 在登录/每日自动补打 ACL；
- Windows 防火墙仅按 IP 生效（属于 DNS 快照封堵），域名级封堵仍以代理规则为准。

---

## macOS 伴生脚本

仓库附带 `macos/wb-guard-mac.sh`（支持 `audit | harden | restore`）：

```bash
bash macos/wb-guard-mac.sh audit
sudo bash macos/wb-guard-mac.sh harden
sudo bash macos/wb-guard-mac.sh restore
```

> 说明：在 macOS 上修改 `/Applications/WorkBuddy.app` 内部文件权限（`chmod 000`）可能破坏代码签名完整性校验或触发部分系统版本的 TCC 重新授权。若不想改动 `.app` 包，建议直接导入 `rules/shadowrocket.sgmodule` / `rules/clash-mihomo.yaml`，或改用不含 TuringShield 与 QIMEI 原生 SDK 的 `codebuddy` CLI。

---

## 运行自测

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\win\Run-Tests.ps1
```

```bash
bash tests/macos/test_mac_guard.sh
```

---

## 开源协议

[MIT License](./LICENSE)
