# OpenSplit System Architecture & Authoritative Contract

> **Status**: Authoritative Engineering Contract (v1.0)
> **Target Platform**: OpenWrt 23.05 / 24.10 / `main` (`fw4` + `nftables` + `dnsmasq-full` + `iproute2` + `procd` + LuCI JS)
> **Hardware Offload Compatibility**: First-class support for both **Qualcomm Upstream PPE + NSS Wi-Fi (`JuliusBairaktaris/openwrt-ppe-nss`, `ppe-nss` branch)** and **Classic Qualcomm QCA NSS-ECM (`qca-nss-ecm`)**, plus generic OpenWrt routers.
> **Normative Companion**: All Qualcomm PPE / NSS / Wi-Fi NSS invariants in [`docs/NSS_GUIDE.md`](NSS_GUIDE.md) are binding requirements of this specification.

---

## 1. Architectural Overview & Core Invariants

OpenSplit is a pure **Layer-3 Policy-Based Routing (L3 PBR)** gateway split-routing engine for OpenWrt. It steers selected LAN client traffic to one or more bypass/side-router gateways based on GeoIP, GeoSite (via `dnsmasq-full` `nftset`), custom CIDRs/domains/ports, and per-device direct-bypass rules, while continuously probing gateway health (IPv4 & IPv6) and failing over cleanly to direct WAN.

### 1.1 Non-Negotiable Design Principles

1. **Zero Userspace Data-Plane Forwarding**: No TUN, no TPROXY, no REDIRECT, no proxy daemon on the main router. All packet forwarding stays 100% in the Linux kernel / hardware offload engines.
2. **Direct Traffic Hardware Offload Preservation**: Unmarked / direct traffic (`DIRECT_MARK` in `ct mark`, zero in OpenSplit `meta mark` bits) follows the `main` routing table straight to WAN — preserving 100% wire-speed PPE / NSS / Wi-Fi NSS hardware offload.
3. **Strict `fw4` Isolation**: OpenSplit operates exclusively inside its own table **`table inet opensplit`**. It **NEVER** edits `table inet fw4`, **NEVER** touches `flowtable ft`, **NEVER** flips `firewall.@defaults[0].flow_offloading*`, and **NEVER** runs `nft flush ruleset`.
4. **Dual Qualcomm Offload Stack Awareness**:
   - **`ppe-nss`** (`JuliusBairaktaris/openwrt-ppe-nss`, Kernel 6.18+, `qca_edma` + `qca_ppe` + `nss-wifi-drv` + `ath11k`): **Requires** `flow_offloading='1'` and `flow_offloading_hw='1'`, `bridge-nf-call-iptables/ip6tables='0'`, and no NAT66 on main router.
   - **`nss-ecm`** (Qosmio / ImmortalWrt / Lean NSS, `qca-nss-ecm` + `qca-nss-drv`): **Requires** `flow_offloading='0'` and `flow_offloading_hw='0'`.
   - **`generic`**: Standard OpenWrt without Qualcomm PPE/NSS.
   - OpenSplit **detects and audits** these settings (`check-nss` / LuCI), but **NEVER** stops/reloads `ath11k`, `nss-wifi`, `ecm`, `qca_nss_drv`, or silently rewrites `fw4` offload flags.
5. **Dual-Stack IPv4 + IPv6 Native**:
   - Independent IPv4 and IPv6 gateway health tracking & failover.
   - Automatic LAN IPv6 Prefix Delegation (PD) GUA synchronization via `netifd` hotplug into `@local_v6`.
   - Per-device bypass by **MAC address (`ether saddr`)** as primary mechanism (transparently covering IPv4 + IPv6 RFC 8981 privacy temporary addresses + PD prefix changes), plus static IPv4, static IPv6, and **IPv6 Interface-ID suffix** (`ip6 saddr & ::ffff:ffff:ffff:ffff == ::xxxx`).
6. **Zero-Downtime Atomic Updates & Local Testability**:
   - All `nftables` mutations use atomic `nft -f -` transactions.
   - Gateway failover/failback swaps only lightweight `mark_gw_<id>` and `restore_marks` chains — **never** flushing large GeoIP or dynamic GeoSite sets.
   - All POSIX `ash` modules support injectable paths/commands (`OPENSPLIT_*` env vars) so the full logic, nft generator, watchdog state machine, rpcd handler, and LuCI JS views are 100% automated-testable with Git Bash + Python 3.12 + Node.js on non-OpenWrt hosts.

---

## 2. Repository File Layout & Ownership Boundaries

```text
OpenSplit/
├── README.md                                           # Project overview, quickstart, topology & CLI docs
├── docs/
│   ├── ARCHITECTURE.md                                 # [Owned: architect] Authoritative system contract (this file)
│   └── NSS_GUIDE.md                                    # [Owned: nss-researcher] Qualcomm PPE+NSS & NSS-ECM spec & deployment guide
├── opensplit/                                          # OpenWrt core package directory (PKGARCH:=all, IPK & APK compatible)
│   ├── Makefile                                        # OpenWrt package Makefile for `opensplit`
│   └── files/                                          # Installed into router rootfs by `opensplit` package
│       ├── etc/
│       │   ├── config/
│       │   │   └── opensplit                           # [Owned: architect] Default UCI configuration
│       │   ├── init.d/
│       │   │   └── opensplit                           # [Owned: core-dev] procd service script + watchdog respawn + reload triggers
│       │   └── hotplug.d/
│       │       ├── iface/
│       │       │   └── 95-opensplit                    # [Owned: core-dev] WAN/WAN6/LAN hotplug (IPv6 PD refresh, route recovery)
│       │       └── firewall/
│       │           └── 95-opensplit                    # [Owned: core-dev] fw4 reload hook (re-verify table inet opensplit & NSS invariants)
│       └── usr/
│           ├── bin/
│           │   └── opensplit                           # [Owned: core-dev] CLI entry point
│           ├── lib/
│           │   └── opensplit/
│           │       ├── common.sh                       # [Owned: core-dev] Logging, UCI helpers, env injection, validators, atomic write, JSON helpers
│           │       ├── nss.sh                          # [Owned: core-dev] PPE+NSS/NSS-ECM detection, check-nss doctor, sysctl guard, safe defunct
│           │       ├── route.sh                        # [Owned: core-dev] fwmark/rt_table allocation, ip -4/-6 rule & route, PD collector
│           │       ├── nft.sh                          # [Owned: core-dev] table inet opensplit generator, atomic apply, fast failover swap
│           │       ├── core.sh                         # [Owned: core-dev] Lifecycle orchestrator (start/stop/reload/status/test-route)
│           │       ├── geo.sh                          # [Owned: geo-watchdog-dev] GeoIP/GeoSite download, normalization, cache, dnsmasq nftset gen
│           │       └── watchdog.sh                     # [Owned: geo-watchdog-dev] Dual-stack gateway probe daemon, hysteresis, failover/failback, state.json writer
│           └── libexec/
│               └── rpcd/
│                   └── opensplit                       # [Owned: luci-dev] rpcd/ubus backend (`status`, `nss_check`, `update_geo`, `test_route`, `list_neighbors`, `reload`)
├── luci-app-opensplit/                                 # OpenWrt LuCI JS application package (LUCI_PKGARCH:=all)
│   ├── Makefile                                        # [Owned: luci-dev] LuCI package Makefile using $(TOPDIR)/feeds/luci/luci.mk
│   ├── root/
│   │   └── usr/
│   │       └── share/
│   │           ├── luci/
│   │           │   └── menu.d/
│   │           │       └── luci-app-opensplit.json     # [Owned: luci-dev] LuCI navigation menu definition
│   │           └── rpcd/
│   │               └── acl.d/
│   │                   └── luci-app-opensplit.json     # [Owned: luci-dev] rpcd ACL grants (UCI + ubus)
│   ├── htdocs/
│   │   └── luci-static/
│   │       └── resources/
│   │           ├── opensplit/
│   │           │   ├── bridge.js                       # [Owned: luci-dev] LuCI ubus/UCI bridge + SPA hash routing
│   │           │   ├── opensplit-ui.js                 # [Owned: luci-dev] Pre-built React + HeroUI SPA bundle
│   │           │   └── opensplit-ui.css                # [Owned: luci-dev] Pre-built Light-DOM scoped Tailwind v4 stylesheet
│   │           └── view/
│   │               └── opensplit/
│   │                   └── overview.js                 # [Owned: luci-dev] Single LuCI SPA entry point (no duplicate LuCI tabs)
│   └── po/
│       ├── templates/
│       │   └── opensplit.pot                           # [Owned: luci-dev] i18n template
│       └── zh_Hans/
│           └── opensplit.po                            # [Owned: luci-dev] Simplified Chinese translations
├── scripts/
│   ├── install.sh                                      # [Owned: packaging-dev] Direct SSH/tar deployment helper for live OpenWrt routers
│   └── uninstall.sh                                    # [Owned: packaging-dev] Clean removal helper
└── tests/
    ├── run_all.py                                      # [Owned: qa-dev] Unified automated test runner (Python 3.12 + Git Bash + Node.js)
    ├── test_core_nft_route.py                          # [Owned: qa-dev] Unit/integration tests for common.sh, nss.sh, route.sh, nft.sh, core.sh
    ├── test_geo_watchdog.py                            # [Owned: qa-dev] Tests for geo.sh parsing/dnsmasq-nftset & watchdog.sh failover hysteresis
    ├── test_rpcd_luci.py                               # [Owned: qa-dev] Tests for rpcd JSON contracts, ACL/menu JSON schemas, LuCI JS syntax/lint
    └── fixtures/                                       # [Owned: qa-dev] Mock UCI configs, fake /sys/kernel/debug trees (ppe-nss & nss-ecm), sample Geo lists
```

### 2.1 Runtime Directories on Router

| Path | Persistence | Purpose |
|---|---|---|
| `/etc/config/opensplit` | Persistent (`/overlay`) | Authoritative UCI configuration |
| `/etc/opensplit/` | Persistent (`/overlay`) | User local custom IP/domain files (referenced via `file:/etc/opensplit/...`) |
| `/etc/sysctl.d/90-opensplit.conf` | Persistent (managed) | Single-arm topology sysctl parameters only (removed when no single-arm gateway is active) |
| `/var/run/opensplit/` | `tmpfs` (RAM) | `state.json`, `opensplit.nft` (last applied ruleset), `runtime.env`, `geo_update.lock`, `watchdog.pid` |
| `/etc/opensplit/geo/` | Persistent (`/overlay`, configurable via `geo_dir`) | Downloaded & normalized GeoIP (`<tag>.v4`, `<tag>.v6`) and GeoSite (`<tag>.domains`) files + `meta.json` (survives router reboots without re-fetching) |
| `<dnsmasq_conf_dir>/90-opensplit-geosite.conf` | `tmpfs` (RAM) | Generated `dnsmasq-full` `nftset=/domain/...` directives |
| `<dnsmasq_conf_dir>/91-opensplit-dns.conf` | `tmpfs` (RAM) | Generated `dnsmasq` `server=/domain/...` & `no-resolv` DNS gateway split-routing directives (updated atomically on failover/hotplug) |

### 2.2 Testability & Environment Override Contract

Every shell script under `opensplit/files/usr/lib/opensplit/`, `opensplit/files/usr/bin/opensplit`, and `opensplit/files/usr/libexec/rpcd/opensplit` MUST respect these optional environment overrides (defaulting to standard OpenWrt paths when unset):

| Env Variable | Default on OpenWrt | Purpose in Automated Tests |
|---|---|---|
| `OPENSPLIT_LIB_DIR` | `/usr/lib/opensplit` | Load library modules from local repo `opensplit/files/usr/lib/opensplit` |
| `OPENSPLIT_STATE_DIR` | `/var/run/opensplit` | Isolate runtime `state.json`, `.nft`, locks |
| `OPENSPLIT_GEO_DIR` | `/etc/opensplit/geo` (or UCI `geo_dir`) | Isolate GeoIP/GeoSite persistent storage directory |
| `OPENSPLIT_SYS_ROOT` | `/` | Prefix for `/sys/...`, `/proc/...`, `/etc/sysctl.d/...`, `/etc/nss-wifi.pending`, `/tmp/dhcp.leases` |
| `OPENSPLIT_UCI_CONF_DIR` | `/etc/config` | Passed as `uci -c "$OPENSPLIT_UCI_CONF_DIR"` |
| `OPENSPLIT_DNSMASQ_DIR` | *(auto-detected)* | Override target directory for `90-opensplit-geosite.conf` |
| `OPENSPLIT_BIN_PATH` | *(unset)* | Prepended to `PATH` for mock `nft`, `ip`, `uci`, `ubus`, `conntrack`, `sysctl`, `ping`, `curl`, `dnsmasq` binaries |
| `OPENSPLIT_DRY_RUN` | `0` | When `1`, generate configs/nftables/commands without executing destructive kernel mutations |

---

## 3. Authoritative UCI Schema (`/etc/config/opensplit`)

### 3.1 `config global 'main'`

Singleton named section `main`.

| Option | Type | Default | Constraints / Semantics |
|---|---|---|---|
| `enabled` | `bool` (`0`/`1`) | `'0'` | Master switch. Defaults to `'0'` on fresh install so unconfigured gateways never blackhole LAN traffic. |
| `lan_ifaces` | `list string` | `'br-lan'` | Ingress LAN Linux device names (or UCI interface names resolved via `ubus`/network, e.g. `br-lan`, `lan`). Only traffic arriving on these interfaces enters OpenSplit PBR. |
| `wan_ifaces` | `list string` | `'wan'` | Primary IPv4 WAN UCI interface names (used for hotplug monitoring & diagnostics). |
| `wan6_ifaces` | `list string` | `'wan6'` | Primary IPv6 WAN UCI interface names (used for IPv6 PD prefix hotplug updates). |
| `default_policy` | `string` | `'direct'` | Action for traffic matching no bypass device and no split rule: `'direct'` OR a configured `gateway` section ID (e.g. `'gw_main'`). |
| `geo_dir` | `string` | `'/etc/opensplit/geo'` | Persistent directory for downloaded GeoIP/GeoSite files and `meta.json` (stored on `/overlay` flash by default so router reboots never require re-fetching; supports external mounts like `/mnt/sda1/opensplit/geo`). |
| `geo_mirror` | `string` | `'jsdelivr'` | Upstream Geo feed mirror: `'github'`, `'jsdelivr'`, `'ghproxy'`, or `'custom'`. |
| `geo_custom_base_url` | `string` | `''` | Custom base URL prefix when `geo_mirror='custom'` (expects `<base>/geoip/<tag>.list` and `<base>/geosite/<tag>.list`). |
| `auto_update` | `bool` | `'1'` | Enable scheduled automatic GeoIP/GeoSite updates via `crond`. |
| `auto_update_cron` | `string` | `'30 4 * * 1'` | Cron schedule expression for Geo updates (managed in `/etc/crontabs/root` with `# opensplit-auto-update` tag). |
| `geosite_timeout` | `string` | `'6h'` | `nftables` set element timeout for `dnsmasq`-populated GeoSite IPs (`30m`, `6h`, `1d`). |
| `dnsmasq_conf_dir` | `string` | `'auto'` | `'auto'` detects OpenWrt `dhcp.@dnsmasq[0].confdir` (OpenWrt 23.05/24.10 multi-instance safe) falling back to `/tmp/dnsmasq.d`; or explicit directory path. |
| `dns_split` | `bool` | `'1'` | Enable `dnsmasq` DNS gateway split-routing (`91-opensplit-dns.conf`). Routes domain queries to direct WAN DNS or matching bypass gateway DNS in lockstep with split rules, default policy, and failover state. |
| `direct_dns` | `list string` | `[]` | Optional explicit direct WAN DNS servers (e.g. `223.5.5.5`, `119.29.29.29`, `[2400:3200::1]#53`). When empty, auto-detects WAN ISP DNS from `/tmp/resolv.conf.d/resolv.conf.auto` / `ubus`. |
| `nss_mode` | `string` | `'auto'` | Offload stack mode: `'auto'` (recommended; auto-detects `ppe-nss` / `nss-ecm` / `generic`), `'ppe-nss'`, `'nss-ecm'`, `'generic'`, `'off'` (skip NSS checks). |
| `defunct_on_failover` | `bool` | `'1'` | On gateway failover, flush only stale connections marked with that gateway's `fwmark` (`conntrack -D --mark`; ECM `defunct_all` fallback only if `conntrack` CLI is missing). |
| `defunct_on_failback` | `bool` | `'0'` | On gateway recovery, keep existing direct connections intact (`0`, gentle failback recommended by `NSS_GUIDE.md`) or force cutover (`1`). |
| `mark_mask` | `hex` | `'0x00ff0000'` | 32-bit `fwmark`/`ct mark` bitmask owned by OpenSplit. Must be contiguous non-zero bits. |
| `direct_mark` | `hex` | `'0x00fe0000'` | Value inside `mark_mask` denoting explicitly classified direct-WAN connections. |
| `log_level` | `string` | `'info'` | Syslog (`logger -t opensplit`) verbosity: `'error'`, `'warn'`, `'info'`, `'debug'`. |

### 3.2 `config gateway '<gw_id>'`

Named section (`<gw_id>` MUST match `^[a-z][a-z0-9_]{0,23}$`, e.g., `gw_main`, `gw_backup`, `gw_hk`). Multiple gateways are supported.

| Option | Type | Default | Constraints / Semantics |
|---|---|---|---|
| `name` | `string` | `<gw_id>` | Human-readable display name shown in CLI and LuCI. |
| `enabled` | `bool` | `'1'` | Enable or disable this gateway. |
| `ipv4` | `ipv4_addr` | `''` | IPv4 next-hop address of the bypass gateway (e.g. `10.10.10.2` or `192.168.1.2`). Empty disables IPv4 routing for this gateway. |
| `ipv6` | `ipv6_addr \| 'auto'` | `''` | IPv6 next-hop address. Supports `'auto'` (automatically discovers IPv6 from `ipv4` via ARP/NDP neighbor table, preferring link-local `fe80::` > ULA > GUA), or explicit link-local `fe80::...` (requires `iface`) / static ULA `fd00:...` (immune to ISP PD changes). Empty disables IPv6 routing for this gateway. |
| `mac` | `macaddr` | `''` | Gateway MAC address for anti-loop in `prerouting`. Strongly recommended for `single-arm` topology; auto-resolved via `ip neigh` if omitted. |
| `iface` | `string` | `''` | Egress Linux device name (e.g. `lan4`, `lan4.100`, `br-lan`) or UCI interface name. **Required** when `ipv6` is link-local (`fe80::/10`). |
| `topology` | `string` | `'auto'` | `'auto'` (detects `single-arm` if resolved `iface` is in `lan_ifaces`, else `dedicated`), `'dedicated'`, or `'single-arm'`. |
| `dns_server` | `string` | `''` (`auto`) | Optional upstream DNS server for domains routed via this gateway. Empty or `'auto'` queries `<gw.ipv4>#53` (or `<gw.ipv6>[%<dev>]#53` when IPv4 is absent/down). Supports custom ports (`10.10.10.2#1053`) or external DNS IPs (`8.8.8.8#53`) routed through this gateway via `ip rule pref 850..899`. |
| `rt_table` | `uint` | *(auto)* | Linux routing table ID. Auto-allocated sequentially from `201..250` if omitted. Manual values allowed in `200..250` or `300..999` (MUST NOT be `0`, `253`, `254`, `255`). |
| `fwmark` | `hex` | *(auto)* | Gateway mark inside `mark_mask`. Auto-allocated `0x00010000`, `0x00020000`, ... (`slot << 16`) if omitted. Must be non-zero, unique, != `direct_mark`, and `(fwmark & mark_mask) == fwmark`. |
| `priority` | `uint` | `'100'` | Lower value = higher priority (determines `ip rule` preference order within `900..999`). |
| `fallback_gateway` | `string` | `'direct'` | Failover target when this gateway goes DOWN: `'direct'` (WAN direct) or another `<gw_id>` (chained failover; cycle-checked and falls back to `'direct'` if target is also DOWN). |
| `check_type` | `string` | `'tcp'` | Health probe protocol: `'icmp'`, `'tcp'`, `'dns'`, `'http'`, or `'none'` (always treated as UP). |
| `check_target_v4` | `string` | *(auto)* | IPv4 probe target. Defaults: `icmp` → `gw.ipv4`; `tcp` → `<gw.ipv4>:7890` (or user `host:port`); `dns` → `gw.ipv4` (port 53, query `www.gstatic.com`); `http` → `http://cp.cloudflare.com/generate_204` (or `http://<gw.ipv4>:<port>/...`). |
| `check_target_v6` | `string` | *(auto)* | IPv6 probe target. Same format as v4; IPv6 host+port uses bracket notation `[fe80::1]:7890` or `[fd00:10:10::2]:7890`. |
| `check_interval` | `uint` | `'10'` | Seconds between health probe cycles (`>= 2`). |
| `fail_threshold` | `uint` | `'3'` | Consecutive probe failures required to transition `up` → `down` (hysteresis). |
| `recover_threshold` | `uint` | `'2'` | Consecutive probe successes required to transition `down` → `up` (hysteresis). |
| `check_timeout` | `uint` | `'3'` | Per-probe timeout in seconds (`1..check_interval`). |
| `ipv6_failover_independent` | `bool` | `'1'` | When `'1'`, IPv4 and IPv6 fail over and recover independently. When `'0'`, failure of either configured stack fails over both stacks together. |

### 3.3 `config rule '<rule_id>'`

Named or anonymous section, evaluated in ascending `priority` order (tie-breaker: UCI order).

| Option | Type | Default | Constraints / Semantics |
|---|---|---|---|
| `name` | `string` | `''` | Human-readable rule description. |
| `enabled` | `bool` | `'1'` | Enable or disable this rule. |
| `action` | `string` | `'gateway'` | `'direct'` (route via main WAN) or `'gateway'` (route via `gateway` option). |
| `gateway` | `string` | `''` | Target `<gw_id>` (required when `action='gateway'`; ignored when `action='direct'`). |
| `proto` | `string` | `'all'` | L4 protocol filter: `'all'`, `'tcp'`, `'udp'`, `'tcpudp'`, `'icmp'`. |
| `geoip` | `list string` | `[]` | GeoIP tags (`cn`, `private`, `us`, `jp`, `telegram`, ...) or `file:/path` or `url:https://...`. |
| `geosite` | `list string` | `[]` | GeoSite tags (`cn`, `geolocation-!cn`, `google`, `github`, `openai`, `netflix`, ...) or `file:/path` or `url:https://...`. |
| `domain` | `list string` | `[]` | Inline custom domain suffixes (e.g. `example.com`, `openai.com`), compiled into per-rule `dnsmasq` `nftset`. |
| `src_mac` | `list macaddr` | `[]` | Source MAC filter (Ethernet LAN clients). |
| `src_ip` | `list ipv4_cidr` | `[]` | Source IPv4 address / CIDR filter. |
| `src_ip6` | `list ipv6_cidr` | `[]` | Source IPv6 address / CIDR filter. |
| `dst_ip` | `list ipv4_cidr` | `[]` | Destination IPv4 address / CIDR filter. |
| `dst_ip6` | `list ipv6_cidr` | `[]` | Destination IPv6 address / CIDR filter. |
| `dst_port` | `list string` | `[]` | Destination port(s) or range(s) (e.g. `'443'`, `'80,443'`, `'8000-8999'`). Requires `proto` in `tcp`/`udp`/`tcpudp` (if `proto='all'`, auto-expands to `meta l4proto { tcp, udp } th dport ...`). |
| `priority` | `uint` | `'100'` | Evaluation order (lower number = evaluated earlier). |

**Rule Match Semantics (Normative)**:
- Across **filter dimensions**: `(src_match) AND (proto_match) AND (dst_port_match) AND (dst_match)`.
- Within **`src_match`** (`src_mac`, `src_ip`, `src_ip6`): logical **OR** across specified source selectors (empty = any source).
- Within **`dst_match`** (`geoip`, `geosite`, `domain`, `dst_ip`, `dst_ip6`): logical **OR** across all specified destination selectors (empty = any destination). Thus a single rule with `list geoip 'cn'` and `list geosite 'cn'` matches traffic hitting CN GeoIP **OR** CN GeoSite!

### 3.4 `config bypass_device '<dev_id>'`

Per-device direct WAN bypass (always evaluated **before** all split-routing rules).

| Option | Type | Default | Constraints / Semantics |
|---|---|---|---|
| `name` | `string` | `''` | Friendly device name (e.g., `Apple TV`, `Home NAS`). |
| `enabled` | `bool` | `'1'` | Enable or disable bypass for this device. |
| `mac` | `macaddr` | `''` | **Primary recommended identifier** (`aa:bb:cc:dd:ee:ff`, normalized lowercase). Covers IPv4 and **all** IPv6 addresses (including RFC 8981 privacy temporary addresses & dynamic ISP PD prefixes). |
| `ipv4` | `ipv4_cidr` | `''` | Static IPv4 address or CIDR (useful for devices behind downstream L3 routers). |
| `ipv6` | `ipv6_cidr` | `''` | Static IPv6 address or CIDR (ULA or fixed GUA). |
| `ipv6_suffix` | `string` | `''` | 64-bit IPv6 Interface Identifier suffix (e.g. `::1234:5678:9abc:def0` or `::100`). Compiled as `ip6 saddr & ::ffff:ffff:ffff:ffff == <suffix>`, surviving dynamic ISP IPv6 PD prefix changes even behind L3 hops! |
| `comment` | `string` | `''` | Optional operator notes. |

---

## 4. `fwmark` Bitmask, Routing Tables & `ip rule` Allocation

### 4.1 32-Bit `fwmark` / `ct mark` Layout

To guarantee zero conflicts with OpenWrt's `mwan3` (default `mmx_mask = 0x3f00`, bits 8–13), `sqm`/`ctinfo` (typically bits 0–7), and `fw4`/`qosify`, OpenSplit claims **bits 16–23** exclusively:

```text
31      24 23      16 15      8 7       0
+---------+----------+---------+---------+
|  Other  |OpenSplit |  mwan3  | SQM/User|
| 0xff00  | 0x00ff   | 0x0000  | 0x0000  |
|   0000  |   0000   |   3f00  |   00ff  |
+---------+----------+---------+---------+
           ^^^^^^^^^^
           OPENSPLIT_MARK_MASK = 0x00ff0000
           OPENSPLIT_CLEAR_MASK = 0xff00ffff  (~mark_mask)
```

| Value (under `0x00ff0000`) | Symbolic Name | Meaning |
|---|---|---|
| `0x00000000` | `UNMARKED` | Packet/connection not yet classified by OpenSplit |
| `0x00010000` .. `0x00320000` | `GW_MARK(1..50)` | Auto-assigned per-gateway marks (`slot << 16`, slots 1–50) |
| `0x00330000` .. `0x00ef0000` | `GW_MARK_CUSTOM` | Available for manual custom `fwmark` assignment |
| `0x00f00000` .. `0x00fd0000` | `RESERVED` | Reserved for future OpenSplit internal flags |
| `0x00fe0000` | `DIRECT_MARK` | Connection explicitly classified as **Direct WAN** (stored in `ct mark` ONLY; `meta mark` bits stay `0` so traffic hits `main` table directly) |
| `0x00ff0000` | `SENTINEL` | Reserved (never assigned) |

**Mandatory Kernel Compatibility Rule**:
- OpenWrt 23.05 (Kernel 5.15) and 24.10 (Kernel 6.6) do **NOT** support non-constant compound bitwise OR in a single nft expression (`meta mark & 0xff00ffff | ct mark & 0x00ff0000` requires Kernel >= 6.13).
- Therefore, ALL OpenSplit `nftables` mark writes MUST use **constant RHS values per gateway**:
  ```nft
  meta mark set (meta mark & 0xff00ffff) | 0x00010000
  ct mark set (ct mark & 0xff00ffff) | 0x00010000
  ```
- This preserves all non-OpenSplit bits (`mwan3`, `sqm`, `fw4`) and compiles identically across Linux 5.15, 6.6, and 6.18+.

### 4.2 Routing Table ID Allocation

| Range | Allocation |
|---|---|
| `0`, `253`, `254`, `255` | Linux kernel reserved (`unspec`, `default`, `main`, `local`) — **FORBIDDEN** |
| `1..199` | Reserved for `mwan3` / `pbr` / user scripts — untouched |
| **`201..250`** | **OpenSplit default auto-allocated gateway tables** (slot 1 → `201`, slot 2 → `202`, ..., slot 50 → `250`) |
| `300..999` | Allowed for manual `option rt_table` overrides |

Per-gateway routes installed by `route.sh`:
```sh
# IPv4 (when gw.ipv4 is set)
ip -4 route replace default via <GW_V4> dev <GW_DEV> table <RT_TABLE> onlink

# IPv6 (when gw.ipv6 is set; `dev` mandatory for fe80:: link-local next-hops)
ip -6 route replace default via <GW_V6> dev <GW_DEV> table <RT_TABLE>
```
*(Note: `onlink` for IPv4 is optional/used only when needed, omitted if kernel/busybox `ip` rejects it; standard `ip -4 route replace default via <GW_V4> dev <GW_DEV> table <RT_TABLE>` is primary, with `onlink` fallback if route add returns `Nexthop has invalid gateway`.)*

### 4.3 `ip -4 rule` & `ip -6 rule` Priority (`pref`) Ranges

| `pref` Range | Owner / Purpose |
|---|---|
| `0` | Kernel `from all lookup local` |
| **`800..849`** | **OpenSplit watchdog external probe rules** (`iif lo to <PROBE_IP> lookup <RT_TABLE> pref <800 + slot>`). Installed ONLY when a gateway configures an external probe IP (`target != gw_ip`), allowing the watchdog to probe through the gateway's routing table even while LAN traffic has failed over to direct WAN! |
| **`850..899`** | **OpenSplit external gateway DNS rules** (`iif lo to <DNS_IP> lookup <RT_TABLE> pref <850 + slot>`). Installed ONLY when `dns_split='1'`, the gateway stack is UP, and `gateway.dns_server` points to an external DNS IP (`dns_ip != gw_ip`); deleted immediately on failover/stop! |
| **`900..999`** | **OpenSplit LAN PBR rules** (`fwmark <GW_MARK>/0x00ff0000 lookup <RT_TABLE> pref <900 + rank>`). Present ONLY while that gateway's IPv4/IPv6 stack is `up`; deleted immediately on failover! |
| `1001..2253` | `mwan3` (untouched; OpenSplit unmarked/direct traffic naturally falls through to `mwan3` if installed) |
| `32766` | Kernel `from all lookup main` |
| `32767` | Kernel `from all lookup default` |

---

## 5. `nftables` Architecture (`table inet opensplit`)

### 5.1 Complete Table & Chain Layout

OpenSplit generates a single atomic file `/var/run/opensplit/opensplit.nft` and loads it via:
```sh
nft -f /var/run/opensplit/opensplit.nft
```
The file starts with an idempotent table creation + flush preamble (safe even if table does not exist yet):
```nft
table inet opensplit
flush table inet opensplit

table inet opensplit {
    # --- Persistent Named Traffic Counters (survive failover chain flushes) ---
    counter cnt_direct { }
    counter cnt_gw_main { }

    # --- Interface & Topology Sets ---
    set lan_ifaces        { type ifname; elements = { "br-lan" }; }
    set single_arm_ifaces { type ifname; }

    # --- Anti-Loop Gateway Sets (Critical for Single-Arm) ---
    set bypass_gw_mac     { type ether_addr; }
    set bypass_gw_v4      { type ipv4_addr; }
    set bypass_gw_v6      { type ipv6_addr; }

    # --- Local / Reserved / Dynamic LAN IPv6 PD Sets ---
    set local_v4 {
        type ipv4_addr
        flags interval
        auto-merge
        elements = {
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
            169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
            224.0.0.0/4, 240.0.0.0/4
        }
    }
    set local_v6 {
        type ipv6_addr
        flags interval
        auto-merge
        elements = {
            ::/128, ::1/128, 64:ff9b::/96, 100::/64,
            2001:db8::/32, fc00::/7, fe80::/10, ff00::/8
            # + dynamically injected LAN IPv6 PD GUA prefixes
        }
    }

    # --- Per-Device Direct Bypass Sets ---
    set direct_macs   { type ether_addr; }
    set direct_src_v4 { type ipv4_addr; flags interval; auto-merge; }
    set direct_src_v6 { type ipv6_addr; flags interval; auto-merge; }

    # --- GeoIP CIDR Sets (interval + auto-merge, one v4/v6 pair per referenced tag) ---
    set geoip_cn_v4 {
        type ipv4_addr
        flags interval
        auto-merge
        # populated from /etc/opensplit/geo/geoip_cn.v4
    }
    set geoip_cn_v6 {
        type ipv6_addr
        flags interval
        auto-merge
        # populated from /etc/opensplit/geo/geoip_cn.v6
    }

    # --- GeoSite / Custom Domain Dynamic Sets (populated by dnsmasq-full nftset) ---
    # IMPORTANT: NO `flags interval` here! Single host IPs from dnsmasq perform
    # O(1) hash lookup without interval-tree churn or unbounded-range kernel bugs.
    set geosite_cn_v4 {
        type ipv4_addr
        flags timeout
        timeout 6h
        gc-interval 5m
    }
    set geosite_cn_v6 {
        type ipv6_addr
        flags timeout
        timeout 6h
        gc-interval 5m
    }

    # --- Action Sub-Chains ---
    chain action_direct {
        ct mark set (ct mark & 0xff00ffff) | 0x00fe0000 counter name "cnt_direct" accept
    }

    # Per-gateway action chain (atomically rewritten on failover/failback without touching Geo sets!)
    chain mark_gw_main {
        meta nfproto ipv4 meta mark set (meta mark & 0xff00ffff) | 0x00010000 ct mark set (ct mark & 0xff00ffff) | 0x00010000 counter name "cnt_gw_main" accept
        meta nfproto ipv6 meta mark set (meta mark & 0xff00ffff) | 0x00010000 ct mark set (ct mark & 0xff00ffff) | 0x00010000 counter name "cnt_gw_main" accept
    }

    # Established-connection mark restoration (atomically rewritten on failover/failback!)
    # CRITICAL for openwrt-ppe-nss: nft_flow_route() reads skb->mark (meta mark) in forward
    # chain when offloading to flowtable ft. Restoring ct mark -> meta mark prevents WAN leaks!
    chain restore_marks {
        meta nfproto ipv4 ct mark & 0x00ff0000 == 0x00010000 meta mark set (meta mark & 0xff00ffff) | 0x00010000 counter name "cnt_gw_main" accept
        meta nfproto ipv6 ct mark & 0x00ff0000 == 0x00010000 meta mark set (meta mark & 0xff00ffff) | 0x00010000 counter name "cnt_gw_main" accept
    }

    # Reply-direction (download) traffic accounting for already-classified connections
    chain count_reply {
        ct mark & 0x00ff0000 == 0x00000000 return
        ct mark & 0x00ff0000 == 0x00fe0000 counter name "cnt_direct" accept
        ct mark & 0x00ff0000 == 0x00010000 counter name "cnt_gw_main" accept
    }

    # Per-device direct bypass chain
    chain bypass_devices {
        ether saddr @direct_macs jump action_direct
        ip saddr @direct_src_v4 jump action_direct
        ip6 saddr @direct_src_v6 jump action_direct
        # Example IPv6 interface-ID suffix rule (emitted for each bypass_device.ipv6_suffix):
        # ip6 saddr & ::ffff:ffff:ffff:ffff == ::1234:5678:9abc:def0 jump action_direct
    }

    # --- Main Ingress Classification Chain ---
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;

        # 0. Count reply-direction (download) packets for OpenSplit-classified flows
        ct direction reply jump count_reply

        # 1. Only inspect configured LAN ingress interfaces (WAN & dedicated bypass iface zero-cost accept)
        iifname != @lan_ifaces accept

        # 2. Anti-loop: traffic originating from bypass gateways immediately accepted
        ether saddr @bypass_gw_mac accept
        ip saddr @bypass_gw_v4 accept
        ip6 saddr @bypass_gw_v6 accept

        # 3. Local / LAN-to-LAN / Wi-Fi-to-LAN / Multicast / Dynamic LAN IPv6 PD early accept
        fib daddr type { local, broadcast, multicast, anycast } accept
        ip daddr @local_v4 accept
        ip6 daddr @local_v6 accept

        # 4. O(1) Fast-path for already-classified connections
        ct mark & 0x00ff0000 == 0x00fe0000 counter name "cnt_direct" accept
        jump restore_marks

        # 5. Per-device direct bypass (MAC first for IPv6 privacy extensions)
        jump bypass_devices

        # 6. User split-routing rules (ordered by ascending priority)
        ip daddr @geoip_cn_v4 jump action_direct
        ip6 daddr @geoip_cn_v6 jump action_direct
        ip daddr @geosite_cn_v4 jump action_direct
        ip6 daddr @geosite_cn_v6 jump action_direct

        # 7. Default policy
        jump mark_gw_main
    }

    # --- Single-Arm IPv6 Anti-Redirect Chain ---
    # Linux has no net.ipv6.conf.*.send_redirects sysctl; must drop ICMPv6 Type 137 in nftables!
    chain output {
        type filter hook output priority filter; policy accept;
        oifname @single_arm_ifaces icmpv6 type nd-redirect counter drop
    }
}
```

### 5.2 Fast Atomic Failover / Failback Transaction (Sub-2ms, Zero Geo Set Reload)

When gateway `<gw_id>` transitions state for family `v4` or `v6` (`up` → `down` or `down` → `up`), `nft.sh` executes a tiny atomic `nft -f -` transaction that ONLY replaces `mark_gw_<gw_id>` and `restore_marks`:

- **On `gw_main` IPv4 DOWN** (with `fallback_gateway = 'direct'`):
  ```nft
  flush chain inet opensplit mark_gw_main
  add rule inet opensplit mark_gw_main meta nfproto ipv4 jump action_direct
  add rule inet opensplit mark_gw_main meta nfproto ipv6 meta mark set (meta mark & 0xff00ffff) | 0x00010000 ct mark set (ct mark & 0xff00ffff) | 0x00010000 counter name "cnt_gw_main" accept
  flush chain inet opensplit restore_marks
  add rule inet opensplit restore_marks meta nfproto ipv4 ct mark & 0x00ff0000 == 0x00010000 ct mark set (ct mark & 0xff00ffff) | 0x00fe0000 counter name "cnt_direct" accept
  add rule inet opensplit restore_marks meta nfproto ipv6 ct mark & 0x00ff0000 == 0x00010000 meta mark set (meta mark & 0xff00ffff) | 0x00010000 counter name "cnt_gw_main" accept
  ```
- **Control-plane ordering (strictly enforced to avoid race-condition blackholes)**:
  - **Failover (`up` → `down`)**:
    1. Delete `ip -4/-6 rule fwmark <GW_MARK>/0x00ff0000 lookup <RT_TABLE>`.
    2. Atomically update `mark_gw_<gw_id>` and `restore_marks` in `nft`.
    3. If `defunct_on_failover == '1'`, clear stale flows for `<GW_MARK>` via `nss.sh` (see §7.3).
  - **Failback (`down` → `up`)**:
    1. Ensure `ip -4/-6 route replace default ... table <RT_TABLE>` and `ip -4/-6 rule add fwmark <GW_MARK>/0x00ff0000 lookup <RT_TABLE> pref <PRIO>` are installed FIRST.
    2. Atomically restore `mark_gw_<gw_id>` and `restore_marks` in `nft`.
    3. If `defunct_on_failback == '1'`, optionally defunct stale flows; otherwise gentle failback (default).

### 5.3 Dynamic LAN IPv6 PD Prefix Hotplug Update

When `/etc/hotplug.d/iface/95-opensplit` receives `ifup` or `ifupdate` on any interface in `wan6_ifaces` or `lan_ifaces`:
1. `route.sh` collects current LAN IPv6 addresses & delegated prefixes via `ubus call network.interface.<lan> status` (falling back to `ip -6 addr show dev <dev> scope global`).
2. `nft.sh` atomically refreshes ONLY `set local_v6` (preserving all static reserved prefixes + updated LAN GUA prefixes):
   ```nft
   flush set inet opensplit local_v6
   add element inet opensplit local_v6 { ::/128, ::1/128, 64:ff9b::/96, 100::/64, 2001:db8::/32, fc00::/7, fe80::/10, ff00::/8, <CURRENT_LAN_PD_PREFIXES...> }
   ```
3. `route.sh` verifies all enabled gateway routing tables still have their default routes (recovering any route dropped by interface flap).

---

## 6. GeoIP / GeoSite Pipeline & `dnsmasq-full` `nftset` Integration

### 6.1 Upstream Feeds & Mirror Resolution

| `geo_mirror` | Base URL |
|---|---|
| `github` | `https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo` |
| `jsdelivr` (default) | `https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo` |
| `ghproxy` | `https://gh-proxy.com/https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo` |
| `custom` | `${geo_custom_base_url}` |

- **GeoIP URL**: `<base>/geoip/<tag>.list` (with automatic multi-mirror failover across `cdn.jsdelivr.net`, `testingcf.jsdelivr.net`, `gh-proxy.com`, `gh-proxy.org`, `fastly.jsdelivr.net`, `gcore.jsdelivr.net`, `raw.githubusercontent.com`, and secondary `Loyalsoldier/geoip` fallback when using built-in mirrors).
- **GeoSite URL**: `<base>/geosite/<tag>.list` (same multi-mirror failover chain when using built-in mirrors, plus `%21`-encoded fallback for tags containing `!` such as `geolocation-!cn`; retries switch to IPv4 + HTTP/1.1 and reject HTML/JSON error pages before persisting).
- **Local & Direct URL sources**:
  - `file:/etc/opensplit/my_list.txt` → read directly from filesystem (no download).
  - `url:https://...` → downloaded directly via `curl` or `uclient-fetch` with `--timeout` / `-T 30`.
- **Sanitized Set Name**: Tag name sanitized to `[a-z0-9_]` (e.g., `geolocation-!cn` → `geolocation_not_cn`, replacing `!` with `not_` and non-alnum with `_`; `file:` / `url:` hashed to short 8-char suffix like `custom_a1b2c3d4`).

### 6.2 Normalization & Validation (`geo.sh`)

- **GeoIP normalization**:
  - Strip `#` / `//` comments, `\r`, leading/trailing whitespace.
  - Accept Clash-style `IP-CIDR,1.2.3.0/24` / `IP-CIDR6,2001::/32` prefixes by stripping leading `IP-CIDR(6)?,` and trailing `,no-resolve`.
  - Split IPv4 entries (`^[0-9.]+(/[0-9]+)?$`) into `<geo_dir>/geoip_<safe_tag>.v4` and IPv6 entries (`^[0-9a-fA-F:]+(/[0-9]+)?$`) into `<geo_dir>/geoip_<safe_tag>.v6`.
  - Deduplicate and reject invalid entries.
- **GeoSite normalization**:
  - Strip comments, `\r`, whitespace.
  - Normalize `+.example.com`, `.example.com`, `DOMAIN-SUFFIX,example.com`, `DOMAIN,example.com`, `full:example.com` → `example.com`.
  - Ignore unsupported `regexp:` / `keyword:` / `DOMAIN-KEYWORD,` lines (logged at `debug`).
  - Validate RFC hostname characters (`^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$`), lowercase, deduplicate → `<geo_dir>/geosite_<safe_tag>.domains`.

### 6.3 `dnsmasq-full` `nftset` Generation

- OpenSplit detects the active `dnsmasq` `confdir` dynamically:
  1. If `OPENSPLIT_DNSMASQ_DIR` is set → use it.
  2. If `global.dnsmasq_conf_dir != 'auto'` → use it.
  3. Query `uci -q get dhcp.@dnsmasq[0].confdir`; if empty, inspect `/var/etc/dnsmasq.conf.*` for `conf-dir=`; fallback to `/tmp/dnsmasq.d`.
- Generates `<confdir>/90-opensplit-geosite.conf` atomically (batching up to 8 domains per line, max ~400 bytes/line, well within dnsmasq's line limit):
  ```conf
  # Auto-generated by OpenSplit - DO NOT EDIT
  nftset=/baidu.com/qq.com/taobao.com/4#inet#opensplit#geosite_cn_v4,6#inet#opensplit#geosite_cn_v6
  ```
- **Startup Ordering Invariant**: `nft.sh` MUST create `table inet opensplit` and all `geosite_*` / `rule_*_dom_*` sets **BEFORE** `geo.sh` writes `90-opensplit-geosite.conf` and reloads `dnsmasq` (`/etc/init.d/dnsmasq reload`).
- **Capability Check**: `dnsmasq --version 2>/dev/null | grep -q 'nftset'`. If absent (e.g., user only has `dnsmasq` instead of `dnsmasq-full`), OpenSplit skips writing `90-opensplit-geosite.conf`, logs a `WARN`, reports `dnsmasq_nftset_supported: false` in `state.json`, and continues running GeoIP + custom IP + device bypass cleanly!

---

## 7. Qualcomm PPE+NSS & NSS-ECM Invariants (From `docs/NSS_GUIDE.md`)

### 7.1 Dual-Stack Auto-Detection Algorithm (`nss.sh`)

```sh
nss_detect_stack() {
    # Respect explicit override if configured != auto
    # 1. Upstream PPE + NSS Wi-Fi (JuliusBairaktaris/openwrt-ppe-nss)
    if ls "${SYS_ROOT}/sys/kernel/debug"/*.ppe/offload >/dev/null 2>&1 \
       || [ -d "${SYS_ROOT}/sys/module/nss_wifi_drv" ] \
       || [ -d "${SYS_ROOT}/sys/module/qca_ppe" ] \
       || ls "${SYS_ROOT}/sys/kernel/debug"/*.nss/boot >/dev/null 2>&1; then
        echo "ppe-nss"
        return 0
    fi
    # 2. Classic Qualcomm NSS-ECM (Qosmio / ImmortalWrt / Lean / edma-nss)
    if [ -d "${SYS_ROOT}/sys/kernel/debug/ecm" ] \
       || [ -d "${SYS_ROOT}/sys/module/ecm" ] \
       || [ -d "${SYS_ROOT}/sys/module/qca_nss_drv" ]; then
        echo "nss-ecm"
        return 0
    fi
    # 3. Generic OpenWrt
    echo "generic"
}
```

### 7.2 Mandatory `check-nss` Doctor Matrix

`opensplit check-nss [--json]` runs ALL applicable checks and emits structured results (`id`, `level`: `ok|info|warn|error`, `message`, `remediation`):

| Check ID | Applies To | Verification | Expected Healthy State | On Violation |
|---|---|---|---|---|
| `debugfs_mounted` | `ppe-nss`, `nss-ecm` | `/sys/kernel/debug` has entries / mountpoint | Mounted | `info` |
| `fw4_flow_offloading` | `ppe-nss` | `uci firewall.@defaults[0].flow_offloading` == `1` AND `flow_offloading_hw` == `1` | Both `1` | **`error`** (PPE & Wi-Fi NSS route offload disabled!) |
| `fw4_flow_offloading_conflict` | `nss-ecm` | `flow_offloading` and `flow_offloading_hw` both `0` or unset | Both `0`/unset | **`error`** (`nf_flow_table` conflicts with `qca-nss-ecm`!) |
| `wifi_nss_ppe` | `ppe-nss` | `/sys/module/ath11k/parameters/nss_offload` == `1`, `*.nss/boot` == `1`, no stale `/etc/nss-wifi.pending` (uptime > 120s) | All satisfied | `warn` (hang guard or Wi-Fi NSS inactive) |
| `wifi_nss_ecm` | `nss-ecm` | `ath11k/parameters/nss_offload` == `1` or `qca-nss-drv/stats/wifi` exists | Present | `info`/`warn` |
| `bridge_nf_call` | All | `net.bridge.bridge-nf-call-iptables` & `ip6tables` (if sysctl exists) | Both `0` | **`error`** on `ppe-nss`; `warn` on `nss-ecm`/`generic` |
| `nat66_conflict` | `ppe-nss` | `nft list table inet fw4` contains no IPv6 `masquerade` | None | `warn` (`nss_flow.c` rejects NAT66 Wi-Fi offload) |
| `single_arm_sysctl` | Single-arm gw active | `send_redirects=0`, `accept_redirects=0` (v4/v6), `rp_filter=2/0`, `src_valid_mark=1`, `nd-redirect` drop rule present | All satisfied | **`error`** |
| `conntrack_cli` | All | `command -v conntrack` | Installed | `warn` (failover cannot flush stale `[OFFLOAD]` flows immediately) |
| `dnsmasq_nftset` | All (if GeoSite/domain rules exist) | `dnsmasq --version` includes `nftset` | Supported | `warn` (GeoSite/domain rules inactive until `dnsmasq-full` installed) |

### 7.3 Sysctl Management & Safe Failover Defunct

- **Sysctl Persistence**: ONLY when at least one enabled gateway has resolved `topology == 'single-arm'`, OpenSplit writes `/etc/sysctl.d/90-opensplit.conf` (targeting `all`, `default`, and each single-arm `<LAN_DEV>`) and applies `send_redirects=0`, `accept_redirects=0` (v4 & v6), `rp_filter=2`, `src_valid_mark=1`. When stopped or switched to `dedicated`, OpenSplit removes `/etc/sysctl.d/90-opensplit.conf`. OpenSplit **NEVER** sets `bridge-nf-call-iptables=1` or edits `/etc/sysctl.d/qca-nss-ecm.conf`.
- **Safe Failover Flow Cleanup (`nss_defunct_gateway <family> <gw_mark> <mark_mask>`)**:
  1. Primary (both `ppe-nss` and `nss-ecm`):
     - If `conntrack` is installed:
       - `family=v4`: `conntrack -f ipv4 -D --mark <gw_mark>/<mark_mask>`
       - `family=v6`: `conntrack -f ipv6 -D --mark <gw_mark>/<mark_mask>`
     - On `ppe-nss` (Kernel 6.18+), deleting `[OFFLOAD]` conntrack triggers `flow_offload_teardown()` → `FLOW_CLS_DESTROY` across both `qca_ppe` and `nss-wifi-drv`.
     - On `nss-ecm`, deleting conntrack triggers `IPCT_DESTROY` → `ecm_conntrack_notifier` targeted defunct.
  2. Fallback ONLY when `conntrack` CLI is absent:
     - On `nss-ecm`: if `/sys/kernel/debug/ecm/ecm_db/defunct_all` is writable, `echo 1 > /sys/kernel/debug/ecm/ecm_db/defunct_all`.
     - On `ppe-nss`: log `WARN` recommending `apk add conntrack` / `opkg install conntrack`; allow natural 30s hardware flowtable idle timeout. **NEVER** attempt `nft flush flowtable` (does not exist), `nft flush ruleset`, or restart `nss-wifi` / `ath11k`!
- **Absolute Prohibitions**: NEVER stop/rmmod `ecm`, `qca_nss_drv`, `ath11k`, `nss-wifi`; NEVER write `front_end_*_stop`; NEVER auto-modify `fw4` `flow_offloading*`.

---

## 8. Watchdog & Dual-Stack Health Probing (`watchdog.sh`)

Managed as a `procd` respawned service instance in `/etc/init.d/opensplit`.

### 8.1 Probe Execution Matrix

| `check_type` | IPv4 Probe | IPv6 Probe |
|---|---|---|
| `icmp` | `ping -4 -c 1 -W <timeout> [-I <iface>] <target>` (BusyBox fallback: `ping -c 1 -W <timeout> <target>`) | `ping -6 -c 1 -W <timeout> [-I <iface>] <target>` (or `ping6`) |
| `tcp` | TCP connect to `<host>:<port>` via `nc -z -w <timeout>` (fallback `curl -4 --connect-timeout <timeout> telnet://<host>:<port>`) | Same with `-6` / `[<host>]:<port>` |
| `dns` | `nslookup -timeout=<timeout> www.gstatic.com <target>` (or `dig +time=<timeout> +tries=1 @<target> www.gstatic.com`) | Same targeting IPv6 DNS server |
| `http` | `curl -4 -fsS -o /dev/null --max-time <timeout> <url>` (fallback `uclient-fetch -4 -T <timeout> -q -O /dev/null <url>`) | Same with `-6` |
| `none` | Always succeeds (`0ms`) | Always succeeds (`0ms`) |

- **External Probe Routing**: If `check_target_v4` resolves to an IP different from `gw.ipv4` (and similarly for v6), `route.sh` installs `ip -4/-6 rule add pref <800+slot> iif lo to <target_ip> lookup <rt_table>` so router-originated probe traffic traverses the bypass gateway even during failover!
- **Hysteresis State Machine** (per gateway, per family `v4`/`v6`):
  - Initial state on startup: run 1 immediate probe (default `up` if probe passes or `check_type='none'`; `down` if initial probe fails so dead gateways don't cause boot blackhole).
  - While `up`:
    - Probe success → `consecutive_fails = 0`, `consecutive_ok++`, record `latency_ms`.
    - Probe failure → `consecutive_ok = 0`, `consecutive_fails++`. If `consecutive_fails >= fail_threshold` → transition `up` → `down`, increment `failover_count`, trigger atomic failover (`route.sh` + `nft.sh` + `nss.sh`).
  - While `down`:
    - Probe failure → `consecutive_ok = 0`, `consecutive_fails++`.
    - Probe success → `consecutive_fails = 0`, `consecutive_ok++`. If `consecutive_ok >= recover_threshold` → transition `down` → `up`, trigger atomic failback (`route.sh` + `nft.sh` + optional `nss.sh`).
- **Coupled Mode (`ipv6_failover_independent='0'`)**: If both v4 and v6 are configured and either transitions to `down`, both are failed over together; recovery requires both to satisfy `recover_threshold`.

---

## 9. Runtime State File Schema (`/var/run/opensplit/state.json`)

Written atomically (`state.json.tmp` → `mv state.json`) by `core.sh` (on start/stop/reload) and `watchdog.sh` (on each probe cycle or state change).

```json
{
  "schema_version": 1,
  "running": true,
  "enabled": true,
  "pid": 1234,
  "started_at": 1734770000,
  "updated_at": 1734770120,
  "default_policy": "gw_main",
  "active_default_policy": "gw_main",
  "mark_mask": "0x00ff0000",
  "direct_mark": "0x00fe0000",
  "nss": {
    "configured_mode": "auto",
    "detected_stack": "ppe-nss",
    "status": "ok",
    "wifi_nss_active": true,
    "hw_offload_flows": 142,
    "warnings": [],
    "errors": []
  },
  "geo": {
    "last_updated": 1734720000,
    "mirror": "jsdelivr",
    "geo_dir": "/etc/opensplit/geo",
    "dnsmasq_nftset_supported": true,
    "sets": {
      "geoip_cn": { "v4_count": 5321, "v6_count": 2180 },
      "geosite_cn": { "domain_count": 48200 }
    }
  },
  "lan_ipv6_prefixes": [
    "240e:3b4:1234:5600::/64"
  ],
  "gateways": {
    "gw_main": {
      "name": "Main Bypass Gateway",
      "enabled": true,
      "iface": "lan4",
      "topology": "dedicated",
      "ipv4": "10.10.10.2",
      "ipv6": "fe80::2e0:4cff:fe68:1234",
      "mac": "00:e0:4c:68:12:34",
      "rt_table": 201,
      "fwmark": "0x00010000",
      "priority": 100,
      "fallback_gateway": "direct",
      "status": "up",
      "v4": {
        "configured": true,
        "status": "up",
        "latency_ms": 2,
        "consecutive_fails": 0,
        "consecutive_ok": 12,
        "last_check": 1734770120,
        "last_change": 1734770000,
        "failover_count": 0
      },
      "v6": {
        "configured": true,
        "status": "up",
        "latency_ms": 3,
        "consecutive_fails": 0,
        "consecutive_ok": 12,
        "last_check": 1734770120,
        "last_change": 1734770000,
        "failover_count": 0
      }
    }
  },
  "stats": {
    "rules_count": 3,
    "bypass_devices_count": 2,
    "direct_packets": 982341,
    "direct_bytes": 1248192012,
    "gateway_packets": {
      "gw_main": 142910
    },
    "gateway_bytes": {
      "gw_main": 184291002
    }
  }
}
```

**Gateway Aggregate `status` Values**:
- `"up"`: All configured stacks (`v4` and/or `v6`) are `up`.
- `"degraded"`: Dual-stack gateway where one stack is `up` and the other is `down`.
- `"down"`: All configured stacks are `down`.
- `"disabled"`: Gateway `enabled='0'`.

---

## 10. Authoritative CLI Interface (`/usr/bin/opensplit`)

```text
Usage: opensplit <command> [options]

Commands:
  start                    Start OpenSplit (routes, nftables, dnsmasq nftset, state)
  stop                     Stop OpenSplit cleanly (preserves fw4 & NSS/Wi-Fi)
  restart                  Stop then start OpenSplit
  reload                   Atomically reload UCI config, routes, and nftables
  status [--json]          Show runtime status, gateway health, NSS summary, counters
  update-geo [--force] [--tag <tag>]
                           Download/normalize GeoIP & GeoSite lists and reload sets
  check-nss [--json]       Run Qualcomm PPE+NSS / NSS-ECM compatibility & health audit
  test-route <target> [--src-ip <ip>] [--src-mac <mac>] [--port <port>] [--proto <tcp|udp>] [--json]
                           Simulate split-routing decision and kernel route lookup for IP/domain
  hotplug-iface <action> <iface>
                           (Internal) Handle netifd interface up/update/down events
  hotplug-fw               (Internal) Handle fw4 reload/restart events
  version                  Print OpenSplit version
```

### 10.1 `test-route --json` Output Contract

```json
{
  "target": "8.8.8.8",
  "resolved_ip": "8.8.8.8",
  "family": "ipv4",
  "src_ip": "192.168.1.50",
  "src_mac": "aa:bb:cc:dd:ee:01",
  "proto": "tcp",
  "port": 443,
  "matched_stage": "default_policy",
  "matched_rule": "default",
  "configured_action": "gateway",
  "configured_gateway": "gw_main",
  "effective_action": "gateway",
  "effective_gateway": "gw_main",
  "failover_active": false,
  "fwmark": "0x00010000",
  "rt_table": 201,
  "kernel_route": "8.8.8.8 via 10.10.10.2 dev lan4 table 201 src 10.10.10.1"
}
```
Possible `matched_stage` values: `"anti_loop"`, `"local_reserved"`, `"bypass_device"`, `"rule"`, `"default_policy"`.

### 10.2 `check-nss --json` Output Contract

```json
{
  "configured_mode": "auto",
  "detected_stack": "ppe-nss",
  "status": "ok",
  "wifi_nss_active": true,
  "hw_offload_flows": 142,
  "summary": { "ok": 7, "info": 0, "warn": 0, "error": 0 },
  "checks": [
    {
      "id": "fw4_flow_offloading",
      "level": "ok",
      "message": "fw4 hardware flow offloading is enabled (flow_offloading=1, flow_offloading_hw=1)",
      "remediation": ""
    }
  ]
}
```
Aggregate `status`: `"error"` if `summary.error > 0`, `"warn"` if `summary.warn > 0`, else `"ok"`.

---

## 11. Authoritative `rpcd` / `ubus` Backend & LuCI JS Contract

### 11.1 `ubus` Object: `opensplit` (`/usr/libexec/rpcd/opensplit`)

| Method | Input JSON | Output JSON | Notes |
|---|---|---|---|
| `status` | `{}` | Schema from §9 (merged with live nft counters) | Read ACL |
| `nss_check` | `{}` | Schema from §10.2 | Read ACL |
| `update_geo` | `{ "force": false, "async": true }` | `{ "ok": true, "running": true, "message": "..." }` | Write ACL; uses lock `/var/run/opensplit/geo_update.lock` |
| `test_route` | `{ "target": "string", "src_ip": "", "src_mac": "", "port": 0, "proto": "tcp" }` | Schema from §10.1 | Read ACL |
| `resolve_gateway_v6` | `{ "ipv4": "10.10.10.2", "iface": "", "mac": "" }` | `{ "ok": true, "ipv4": "...", "ipv6": "fe80::...", "scope": "link-local", "iface": "lan4", "mac": "...", "candidates": [...] }` | Read ACL; resolves gateway IPv6 next-hop from IPv4 via ARP/NDP neighbor table |
| `list_neighbors` | `{}` | `{ "devices": [ { "mac": "aa:bb:cc:dd:ee:01", "hostname": "iPhone", "ipv4": ["192.168.1.50"], "ipv6": ["240e::1", "fe80::1"], "ipv6_suffixes": ["::1"], "iface": "br-lan", "state": "REACHABLE" } ] }` | Read ACL; merges `/tmp/dhcp.leases` + `ip -4/-6 neigh` + `/etc/ethers` |
| `reload` | `{}` | `{ "ok": true, "message": "OpenSplit reloaded" }` | Write ACL |

### 11.2 LuCI Menu & ACL Paths

- **Menu** (`/usr/share/luci/menu.d/luci-app-opensplit.json`):
  - `admin/services/opensplit` → `view: opensplit/overview` (title: `OpenSplit`, order: `60`, single-entry SPA view; internal tabs sync via `#general` / `#gateways` / `#rules` / `#devices` URL hash so LuCI does not render a duplicate tab bar)
- **ACL** (`/usr/share/rpcd/acl.d/luci-app-opensplit.json`):
  ```json
  {
    "luci-app-opensplit": {
      "description": "Grant access to OpenSplit configuration and runtime status",
      "read": {
        "uci": [ "opensplit", "network", "firewall" ],
        "ubus": {
          "opensplit": [ "status", "nss_check", "test_route", "resolve_gateway_v6", "list_neighbors" ],
          "network.interface": [ "dump" ]
        }
      },
      "write": {
        "uci": [ "opensplit" ],
        "ubus": {
          "opensplit": [ "update_geo", "reload" ]
        }
      }
    }
  }
  ```

### 11.3 LuCI View Conventions (OpenWrt 23.05 / 24.10+)

- Pure client-side ES5/ES6 LuCI JS views (`'use strict';`, `'require view';`, `'require form';`, `'require rpc';`, `'require poll';`, `'require ui';`, `'require uci';`) — **zero Lua dependency** (works identically on OpenWrt 23.05 Lua-free images and 24.10+ ucode LuCI).
- `overview.js`: Polls `opensplit.status` every 5s via `poll.add`; displays service badge, per-gateway dual-stack v4/v6 status badges & latency, NSS/PPE stack & doctor check cards (with explicit `ppe-nss` vs `nss-ecm` guidance), Geo set counts + "Update Geo" button, and interactive Route Tester widget (`opensplit.test_route`).
- `devices.js`: Fetches `opensplit.list_neighbors` on load to populate MAC/IPv4/IPv6/suffix dropdown suggestions, with clear inline guidance recommending MAC bypass for IPv6 privacy extensions.
- All user-visible strings wrapped in `_('...')` with complete Simplified Chinese translations in `po/zh_Hans/opensplit.po`.

---

## 12. OpenWrt Packaging & Dependencies

### 12.1 `opensplit` Core Package (`opensplit/Makefile`)

- `PKG_NAME:=opensplit`, `PKG_VERSION:=1.0.0`, `PKG_RELEASE:=1`, `PKGARCH:=all`
- `DEPENDS`: `+nftables +ip-full +kmod-nft-core +kmod-nft-nat +kmod-nft-fib +ca-bundle +curl`
  *(Note: `ip-full` preferred over BusyBox `ip` for full IPv6 `ip -6 rule` / `fwmark` support; `dnsmasq-full` and `conntrack` documented as strongly recommended packages — not hard-conflicting with stock `dnsmasq` so installation never fails on custom builds, while `check-nss` warns clearly if missing.)*
- `conffiles`: `/etc/config/opensplit`
- Compatible with both OpenWrt 23.05 `opkg` (`.ipk`) and OpenWrt 24.10+ / `main` `apk` (`.apk`) buildsystems.

### 12.2 `luci-app-opensplit` Package (`luci-app-opensplit/Makefile`)

- `LUCI_TITLE:=LuCI support for OpenSplit`
- `LUCI_DEPENDS:=+luci-base +opensplit`
- `LUCI_PKGARCH:=all`
- Includes `$(TOPDIR)/feeds/luci/luci.mk`.
