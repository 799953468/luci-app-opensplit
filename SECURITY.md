# Security Policy / 安全策略

## Supported Versions / 支持范围

Security fixes are provided for the latest release and the active `main` branch of **OpenSplit (`luci-app-opensplit`)**.

仅对最新正式版本与 `main` 分支提供安全修复。

## High-Sensitivity Areas / 重点安全边界

OpenSplit runs with `root` privileges on OpenWrt routers and exposes privileged ubus methods to LuCI. Please pay special attention to vulnerabilities in:

- **`rpcd` / ubus Input Handling** (`opensplit/files/usr/libexec/rpcd/opensplit`, `luci-app-opensplit/root/usr/share/rpcd/acl.d/`): command injection, argument injection, arbitrary file read/write, or overly broad ACL permissions.
- **UCI & Shell Execution** (`opensplit/files/usr/lib/opensplit/*.sh`, `opensplit/files/etc/init.d/opensplit`, `scripts/install.sh`): unsafe shell quoting, eval/injection via gateway IDs, rule names, IP/CIDR/MAC values, or remote rule-set URLs.
- **Remote Rule-Set / Geo Downloads** (`opensplit/files/usr/lib/opensplit/geo.sh`): SSRF, unsafe URL schemes, path traversal, or malformed rule injection into `nftables` / `dnsmasq`.
- **LuCI Frontend Boundary** (`frontend/`): XSS via untrusted UCI/conntrack/log strings or unintended privilege actions.
- **CI / Release Supply Chain** (`.github/workflows/`): untrusted fork PR execution (`pull_request_target`) or release token exposure.

## Reporting a Vulnerability / 报告安全漏洞

**Please do NOT open a public GitHub Issue for security vulnerabilities.**

**请勿通过公开 Issue 披露安全漏洞。**

1. Report privately via GitHub Security Advisories:
   **https://github.com/799953468/luci-app-opensplit/security/advisories/new**
2. Include affected OpenSplit / OpenWrt version, reproduction steps or PoC, potential impact, and any suggested mitigation.
3. Initial acknowledgment is targeted within 72 hours; once verified, a fix will be prepared and coordinated before public disclosure.
