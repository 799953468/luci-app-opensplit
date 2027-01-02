<div align="center">

# luci-app-opensplit

**OpenSplit — 面向 OpenWrt (`fw4` / `nftables`) 的纯内核三层策略路由（L3 PBR）双栈网关分流引擎与 LuCI 管理界面**

[![CI Build](https://img.shields.io/github/actions/workflow/status/799953468/luci-app-opensplit/build.yml?style=flat-square&label=CI%20Build)](https://github.com/799953468/luci-app-opensplit/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/799953468/luci-app-opensplit?include_prereleases&style=flat-square&label=Release)](https://github.com/799953468/luci-app-opensplit/releases)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-23.05%20%7C%2024.10%20%7C%2025.12%2B-00B5E2?style=flat-square)](https://openwrt.org/)
[![Package](https://img.shields.io/badge/Package-IPK%20%26%20APK%20(all)-2ea44f?style=flat-square)](https://github.com/799953468/luci-app-opensplit/releases)
[![License](https://img.shields.io/github/license/799953468/luci-app-opensplit?style=flat-square)](LICENSE)

[核心特性](#核心特性) · [安装方法](#安装方法) · [LuCI 界面](#luci-界面功能) · [高通硬件加速](#高通硬件加速原生适配ppe-nss--nss-ecm) · [快速上手](#配置与快速上手) · [常见问题](#常见问题-faq)

</div>

---

## 简介

**OpenSplit** 是一款专为 **OpenWrt 23.05 / 24.10 / 25.12+ / `main`（`fw4` + `nftables`）** 打造的**纯内核三层策略路由（L3 PBR）旁路网关分流插件**。

主路由**不运行 TUN、不做 TPROXY / REDIRECT、不进用户态进程**，仅通过独立 `table inet opensplit` 与内核策略路由（`ip -4/-6 rule`）将需要分流的流量转发给旁路网关（软路由 / 旁路由），直连流量 100% 走主路由 WAN 硬件卸载，完整保留高通 **PPE + NSS / NSS-ECM** 与 **Wi-Fi NSS** 满速转发能力。

---

## 核心特性

- **GeoIP / GeoSite 精准分流、本地持久化与 DNS 网关分流**：原生支持 IPv4 & IPv6 CIDR（GeoIP 集合）、域名动态分流（`dnsmasq-full` `nftset`）、**Geo 规则本地持久化存储**（默认保存在 `/etc/opensplit/geo`，重启路由器直接加载、无需重新拉取，支持自定义路径与防闪存重复写入）、**域名 DNS 查询网关分流**（`91-opensplit-dns.conf`，按规则优先级与默认策略自动分流至直连 WAN DNS 或对应旁路网关 DNS，支持自定义端口、经旁路网关转发外部 DNS 及故障自动切换）、自定义网段 / 域名 / 端口 / 协议及多旁路网关优先级编排。
- **按设备全流量直连绕过**：优先按 **MAC 地址（`ether saddr`）** 匹配，一次覆盖设备的 IPv4 与全部 **IPv6 隐私临时地址（RFC 8981）** 及动态 PD 前缀；同时支持静态 IPv4、静态 IPv6 与 **64 位 IPv6 接口标识符后缀（`ipv6_suffix`）**，LuCI 一键从在线邻居表点选添加。
- **双栈网关健康检查与无感容灾**：独立监控旁路网关 IPv4 / IPv6 健康状态（支持 `ICMP` / `TCP` / `DNS` / `HTTP` 探针与滞后防抖阈值），故障时毫秒级原子切回主路由 WAN 直连（或备用旁路网关），**无需重载上万条 GeoIP 集合，也不丢失 `dnsmasq` 已缓存的 GeoSite 动态 IP**。
- **完整双栈 IPv4 + IPv6 原生支持**：通过 `netifd` hotplug 自动同步 LAN 动态 IPv6 PD 前缀至 `@local_v6`；支持旁路网关 `ipv6='auto'` 自动发现（优先 `fe80::` 链路本地地址 > ULA > GUA），免疫运营商重拨导致的 PD 变化。
- **高通 PPE+NSS / NSS-ECM 与 Wi-Fi NSS 原生友好**：独立 `table inet opensplit`，绝不触碰 `table inet fw4` 与 `flowtable ft`，内置 `check-nss` 一键硬件加速体检与精准按 `fwmark` 清流。
- **架构无关打包（`PKGARCH:=all`）**：核心引擎纯 POSIX `ash`，管理界面采用 **Vite + React 19 + HeroUI v3 + Tailwind CSS v4**（Shadow DOM 隔离挂载，兼容 Bootstrap / Argon / Material 深浅色主题），CI 自动构建 `.ipk` 与 `.apk` 通用包，适用于 **x86_64、aarch64（高通 IPQ / MTK Filogic / RK / 树莓派）、arm、mips** 等全部 OpenWrt 平台。

---

## 适用环境与依赖

| OpenWrt 版本 | 包管理器 | 对应包格式 | 说明 |
|---|---|---|---|
| **OpenWrt 25.12+ / `main` / SNAPSHOT**（含 `openwrt-ppe-nss`） | `apk` | `.apk` | 原生支持 APK 包管理与新内核 PPE+NSS |
| **OpenWrt 23.05 / 24.10**（含 Qosmio / ImmortalWrt / Lean NSS） | `opkg` | `.ipk` | 需使用 `fw4`（`nftables`）防火墙 |

**运行时依赖**（通过 `apk` / `opkg` 安装时自动解析）：
`nftables`、`ip-full`、`dnsmasq-full`、`conntrack`、`curl`、`ca-bundle`、`jshn`、`jsonfilter`、`kmod-nft-core`、`kmod-nft-fib`、`luci-base`

---

## 安装方法

本仓库提供以下三个架构无关（`all`）软件包：

- `opensplit`：核心 L3 PBR 引擎、Watchdog 守护进程、CLI 与 `rpcd` 后端
- `luci-app-opensplit`：LuCI Web 管理界面
- `luci-i18n-opensplit-zh-cn`：LuCI 简体中文语言包

### 方法一：下载预编译包安装（推荐）

前往 [Releases](https://github.com/799953468/luci-app-opensplit/releases)（正式版）或 [GitHub Actions](https://github.com/799953468/luci-app-opensplit/actions/workflows/build.yml)（最新构建产物 Artifacts）下载对应包格式的三个文件并上传至路由器 `/tmp` 目录。

#### OpenWrt 25.12+ / `main` / SNAPSHOT（`apk`）

```sh
cd /tmp
apk update

# 如系统默认安装了精简版 dnsmasq 且需要使用 GeoSite 域名分流，请先替换为 dnsmasq-full：
# apk del dnsmasq && apk add dnsmasq-full

# 安装本地 .apk 软件包（本地未导入自定义公钥时需加 --allow-untrusted）
apk add --allow-untrusted \
  ./opensplit-*.apk \
  ./luci-app-opensplit-*.apk \
  ./luci-i18n-opensplit-zh-cn-*.apk
```

#### OpenWrt 23.05 / 24.10（`opkg`）

```sh
cd /tmp
opkg update

# 如系统默认安装了精简版 dnsmasq 且需要使用 GeoSite 域名分流，请先替换为 dnsmasq-full：
# opkg remove dnsmasq && opkg install dnsmasq-full

opkg install \
  ./opensplit_*.ipk \
  ./luci-app-opensplit_*.ipk \
  ./luci-i18n-opensplit-zh-cn_*.ipk
```

> 安装完成后，刷新 LuCI 浏览器页面，即可在 **网络 → OpenSplit** 中进入管理界面。

---

### 方法二：集成到 OpenWrt 源码编译（Buildroot / SDK）

本仓库采用标准 OpenWrt 多包目录结构（`opensplit/` 与 `luci-app-opensplit/` 平级），支持直接克隆到 `package/` 或通过 `feeds.conf.default` 引入：

#### 方式 A：直接克隆到 `package/`

```sh
# 确保官方 feeds（包含 luci 与 packages）已更新安装
./scripts/feeds update -a && ./scripts/feeds install -a

git clone --depth 1 https://github.com/799953468/luci-app-opensplit.git package/luci-app-opensplit

# 若之前运行过 menuconfig，建议清理扫描缓存
rm -rf tmp
make menuconfig
# 选择 LuCI -> Applications -> luci-app-opensplit（会自动选中依赖 opensplit）

make package/opensplit/compile V=s
make package/luci-app-opensplit/compile V=s
```

#### 方式 B：作为自定义 Feed 引入

在 OpenWrt 源码根目录的 `feeds.conf.default` 末尾追加（需位于 `luci` feed 之后）：

```text
src-git opensplit https://github.com/799953468/luci-app-opensplit.git
```

然后更新并安装 feeds：

```sh
./scripts/feeds update -a && ./scripts/feeds install -a
make menuconfig
# 选择 LuCI -> Applications -> luci-app-opensplit
```

---

### 方法三：一键脚本直接部署（开发调试 / 快速试用）

从电脑通过 SSH 直接推送并安装（自动包含 LuCI 界面与中文翻译，保留已有配置）：

```sh
git clone --depth 1 https://github.com/799953468/luci-app-opensplit.git
cd luci-app-opensplit
sh scripts/install.sh --target root@192.168.1.1 --with-luci
```

或在路由器本地解压源码后执行：

```sh
sh scripts/install.sh --with-luci
```

卸载（默认保留配置文件；附加 `--purge` 同时清理配置与缓存）：

```sh
sh scripts/uninstall.sh
```

---

## LuCI 界面功能

登录路由器后台，进入 **网络 → OpenSplit**：

| 页面 | 功能说明 |
|---|---|
| **概览（Overview）** | 运行状态、双栈流量占比条与 IPv6 PD 前缀、双栈网关健康度与探测延迟、高通 NSS / PPE 硬件加速体检卡片、一键更新 Geo 数据库（含后台进度追踪）、实时日志查看器、在线分流模拟测试 |
| **常规设置（General）** | 总开关、LAN / WAN / WAN6 接口、默认策略、DNS 网关分流开关与直连 WAN DNS、Geo 镜像源与定时自动更新、`nss_mode`、故障清流策略 |
| **旁路网关（Gateways）** | 多网关管理、双栈地址、网关 DNS 服务器与接口配置（支持 `ipv6='auto'` 自动发现与一键查找填充）、健康探测协议与故障切换阈值 |
| **分流规则（Split Rules）** | 按优先级编排 GeoIP、GeoSite、自定义域名 / CIDR / 端口 / 协议 / 来源设备规则 |
| **直连设备（Direct Devices）** | 自动合并 `ip -4/-6 neigh` 与 DHCP 租约列出局域网在线设备，一键按 MAC 添加全流量直连，同时支持 IPv4 / IPv6 / 64 位 IPv6 后缀直连 |

---

## 高通硬件加速原生适配（`ppe-nss` & `nss-ecm`）

OpenSplit 针对高通 IPQ（`qualcommax` / IPQ807x / IPQ60xx / IPQ50xx 等）OpenWrt 固件的两大硬件加速架构做了原生自动识别与差异化护航（完整规范见 [docs/NSS_GUIDE.md](docs/NSS_GUIDE.md)）：

| 特性 | 架构 A：`JuliusBairaktaris/openwrt-ppe-nss` (`ppe-nss`) | 架构 B：传统 `qca-nss-ecm`（Qosmio / ImmortalWrt / Lean NSS） |
|---|---|---|
| **自动探测特征** | `/sys/kernel/debug/*.ppe/offload`、`nss_wifi_drv`、`qca_ppe`、`*.nss/boot` | `/sys/kernel/debug/ecm`、`ecm`、`qca_nss_drv` |
| **`fw4` `flow_offloading_hw`** | **要求开启（`1`）**（有线 PPE + 无线 NSS 路由共走 `flowtable ft`） | **要求关闭（`0`）**（避免与 `qca-nss-ecm` 抢流冲突） |
| **规则隔离** | 独立 `table inet opensplit`，**绝不触碰 `table inet fw4` / `flowtable ft`** | 独立 `table inet opensplit`，**绝不触碰 `fw4` / ECM 驱动** |
| **防旁路泄露** | `restore_marks` 链将 `ct mark` 恢复至 `meta mark`（`skb->mark`），保障 `nft_flow_route()` 正确缓存旁路路由 | 维护 `ct mark` 与 `meta mark` 一致，慢路径始终命中 `ip rule` |
| **安全 Failover 清流** | `conntrack -f ipv4/ipv6 -D --mark` 触发 `flow_offload_teardown()` 精准拆流，**不伤直连流与 Wi-Fi NSS** | `conntrack -D --mark` 触发 `IPCT_DESTROY` 精准 defunct（缺 `conntrack` 时兜底 `defunct_all`） |
| **安全红线** | 绝不开启 `bridge-nf-call-iptables/ip6tables`、绝不启用主路由 NAT66、绝不重载 `ath11k` / `nss-wifi` | 绝不停止/卸载 `ecm` / `qca_nss_drv`、绝不静默篡改 `fw4` 开关 |

---

## 架构与报文处理流

```text
LAN / Wi-Fi 客户端报文 (IPv4 / IPv6)
        │
        ▼
[ table inet opensplit :: chain prerouting (priority mangle / -150) ]
  1. iifname != @lan_ifaces          ──▶ accept (WAN & 独立旁路口零开销直通)
  2. ether/ip/ip6 saddr == 旁路网关   ──▶ accept (防单臂环路铁律)
  3. fib local/multicast & @local_v4/v6 (含动态 LAN IPv6 PD) ──▶ accept (LAN/Wi-Fi 互访直通)
  4. ct mark == DIRECT (0x00fe0000)  ──▶ accept (已建直连 O(1) 快速路径 -> 100% 硬件卸载)
     jump restore_marks              ──▶ 恢复已建旁路连接 meta mark -> accept (防 PPE flowtable 泄露)
  5. jump bypass_devices             ──▶ MAC / IPv4 / IPv6 / IPv6-Suffix 设备直连 -> action_direct
  6. 优先级分流规则 (GeoIP / GeoSite / 自定义 CIDR·域名·端口) ──▶ action_direct 或 mark_gw_<id>
  7. default_policy 兜底             ──▶ action_direct 或 mark_gw_<id>
        │
        ├──▶ [直连: meta mark OpenSplit 位为 0] ──▶ ip rule (main) ──▶ WAN (PPE/NSS 100% 硬件卸载)
        └──▶ [旁路: fwmark 0x00010000/0x00ff0000] ──▶ ip -4/-6 rule (pref 900..999) ──▶ table 201 ──▶ 旁路网关
```

- **Mark 位掩码隔离**：固定占用 32-bit `fwmark` 的 `0x00ff0000`（bits 16–23），与 `mwan3`（`0x3f00`）、`SQM`（`0x00ff`）零冲突。
- **路由表与规则优先级隔离**：自动分配路由表 `201..250`；`ip rule` 优先级 `800..849` 用于 Watchdog `iif lo` 探针，`900..999` 用于 LAN PBR（位于 `mwan3` `1001+` 之前）。

完整工程契约见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

---

## 配置与快速上手

### 1. 拓扑选型建议（详见 [docs/NSS_GUIDE.md](docs/NSS_GUIDE.md) 第 8 节）

- **方案 A：独立物理口 / 独立 VLAN 旁路网关（强烈推荐）**
  - 例如将主路由 `lan4` 从 `br-lan` 移出，新建独立 `bypass` 接口（`10.10.10.1/30` + `fd00:10:10::1/64`）并加入防火墙 `bypass` zone。
  - **零三角路由、零主路由 sysctl 修改**，在 `openwrt-ppe-nss` 下直连与旁路双段均可硬件卸载。
- **方案 B：同网段单臂旁路网关（`br-lan`）**
  - `iface` 填 `br-lan`（`topology` 保持 `auto` 即可自动识别为 `single-arm`），填写旁路网关 `ipv4`、`ipv6`（可填 `auto` 或 `fe80::...`）与 `mac`。
  - OpenSplit 自动管理 `/etc/sysctl.d/90-opensplit.conf`（`send_redirects=0`、`accept_redirects=0`、`rp_filter=2`、`src_valid_mark=1`），并在 `output` 链丢弃 `icmpv6 nd-redirect`。
  - **注意**：单臂模式下，旁路网关侧必须开启 SNAT/MASQUERADE（或由代理进程以旁路由自身 IP 发起出站），以杜绝三角路由。

### 2. 命令行快速启动

默认配置模板位于 [opensplit/files/etc/config/opensplit](opensplit/files/etc/config/opensplit)（安装后为 `/etc/config/opensplit`），预置了**中国大陆 GeoIP + GeoSite 直连主路由 WAN、其余流量走 `gw_main` 旁路网关**的经典方案（默认 `enabled='0'`，防止未配好旁路网关前断网）。

```sh
# 1. 下载/更新 GeoIP & GeoSite 列表
opensplit update-geo

# 2. 在 LuCI（网络 -> OpenSplit -> 旁路网关）填好旁路网关地址后启用服务：
uci set opensplit.main.enabled='1'
uci commit opensplit
/etc/init.d/opensplit enable
/etc/init.d/opensplit start

# 3. 执行高通 PPE+NSS / NSS-ECM 健康自检
opensplit check-nss

# 4. 查看运行状态与分流模拟测试
opensplit status
opensplit test-route 8.8.8.8
opensplit test-route 223.5.5.5
```

### 3. CLI 命令参考

| 命令 | 说明 |
|---|---|
| `opensplit start \| stop \| restart \| reload` | 启动、安全停止、重启或零中断原子重载 |
| `opensplit status [--json]` | 查看服务状态、双栈网关健康度、NSS 摘要与流量计数 |
| `opensplit update-geo [--force] [--tag <tag>]` | 更新并归一化 GeoIP / GeoSite 列表，同步刷新 nft 集合与 dnsmasq `nftset` |
| `opensplit check-nss [--json]` | 运行 `ppe-nss` / `nss-ecm` / `generic` 硬件加速与防火墙合规审计 |
| `opensplit test-route <ip\|domain> [--src-ip <ip>] [--src-mac <mac>] [--port <p>] [--proto <tcp\|udp>] [--json]` | 模拟匹配阶段、命中规则、故障切换后生效目标及内核路由结果 |
| `opensplit resolve-gw-v6 <ipv4> [--iface <dev>] [--mac <mac>] [--no-probe] [--json]` | 根据旁路网关 IPv4 地址自动查找对应的 IPv6 下一跳（优先 `fe80::` > ULA > GUA） |
| `opensplit version` | 显示 OpenSplit 版本 |

---

## 常见问题 (FAQ)

<details>
<summary><b>1. OpenWrt 25.12+ 使用 <code>apk add</code> 安装本地 <code>.apk</code> 时提示 <code>UNTRUSTED signature</code>？</b></summary>

OpenWrt 25.12+ 的 `apk` 默认校验软件源签名。手动安装从 GitHub Releases / Actions 下载的本地 `.apk` 包时，添加 `--allow-untrusted` 即可：

```sh
apk add --allow-untrusted ./opensplit-*.apk ./luci-app-opensplit-*.apk ./luci-i18n-opensplit-zh-cn-*.apk
```

</details>

<details>
<summary><b>2. 提示 <code>dnsmasq lacks nftset support</code> 或 GeoSite 域名规则不生效？</b></summary>

OpenWrt 默认预装的精简版 `dnsmasq` 不支持 `nftset`，需替换为 `dnsmasq-full`：

- `apk` 系统：`apk del dnsmasq && apk add dnsmasq-full && /etc/init.d/dnsmasq restart`
- `opkg` 系统：`opkg remove dnsmasq && opkg install dnsmasq-full && /etc/init.d/dnsmasq restart`

</details>

<details>
<summary><b>3. 单臂旁路由开启后网页打不开或连接几秒后卡死？</b></summary>

通常是旁路网关未做 SNAT/MASQUERADE 导致三角路由。请在**旁路网关**（不是主路由！）的 LAN/出向接口开启 IP 动态伪装（Masquerading），或改用推荐的**独立物理口 / 独立 VLAN 拓扑**。详见 [docs/NSS_GUIDE.md](docs/NSS_GUIDE.md)。

</details>

<details>
<summary><b>4. 手机/电脑开启直连设备绕过后，IPv6 流量仍然走旁路由？</b></summary>

现代系统默认开启 IPv6 隐私临时地址（RFC 8981）。请优先使用 **MAC 地址**方式添加直连设备，并在终端 Wi-Fi 设置中为自家 SSID 关闭“私有无线局域网地址 / 随机 MAC”。如果设备位于二级路由器后，可使用 **64 位 IPv6 接口后缀（`ipv6_suffix`）** 匹配。

</details>

---

## 本地开发与自动化测试

### 前端界面开发与构建（`frontend/`）

前端源码位于 `frontend/`（Vite + React + TypeScript + HeroUI v3 + Tailwind CSS v4），自带完整交互式模拟数据源，无需实体路由器即可本地预览：

```sh
cd frontend
npm ci
npm run dev              # 本地预览（默认 http://localhost:5173）
npm test                 # 运行校验与格式化单元测试（Vitest）
npm run build            # 类型检查并构建 LuCI 生产产物至 luci-app-opensplit/htdocs/
```

### 后端与打包测试

无需实体路由器，在 Linux / macOS / Windows（Git Bash + Python 3.12 + Node.js）开发机上即可运行完整单元与集成测试：

```sh
python3 tests/run_all.py
```

---

## 相关文档

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 系统架构、UCI Schema、`fwmark`/路由表、`nftables` 流水线、`state.json` 与 CLI/`rpcd` 完整契约
- [docs/NSS_GUIDE.md](docs/NSS_GUIDE.md) — 高通 `openwrt-ppe-nss` 与 `qca-nss-ecm` 硬件加速深度规范、拓扑部署与实机验证指南

---

## License

本项目采用 [MIT License](LICENSE) 开源许可协议。
