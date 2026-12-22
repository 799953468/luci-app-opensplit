# OpenSplit 高通 NSS / PPE 硬件加速工程规范与部署指南

> 本文档面向 **OpenSplit** 开发者（工程实现规范）与 **Qualcomm IPQ（`qualcommax` / IPQ807x / IPQ60xx / IPQ50xx 等）OpenWrt 用户**（部署与验证指南），同时完整覆盖 **上游 PPE + NSS Wi-Fi（`JuliusBairaktaris/openwrt-ppe-nss`，`ppe-nss` 分支）** 与 **传统厂商 NSS-ECM（`qosmio/openwrt-ipq`、ImmortalWrt / Lean NSS、归档的 `nss-edma-rework`）** 两大加速体系。

---

## 1. 两大高通硬件加速架构全景对比

在 OpenWrt 23.05 / 24.10 / `main`（Linux 6.6 ~ 6.18+）生态中，高通 IPQ 路由器的硬件加速存在**两套截然不同的内核架构**。如果工具不加区分地套用旧经验（例如盲目关闭 `flow_offloading_hw` 或尝试操作 `/sys/kernel/debug/ecm`），将直接导致硬件加速失效。

### 1.1 架构对比矩阵

| 维度 | 架构 A：上游 PPE + NSS Wi-Fi (`openwrt-ppe-nss`) | 架构 B：传统厂商 NSS-ECM (`qca-nss-ecm`) |
|---|---|---|
| **代表固件** | [`JuliusBairaktaris/openwrt-ppe-nss`](https://github.com/JuliusBairaktaris/openwrt-ppe-nss)（`ppe-nss` 分支，OpenWrt `main` / Kernel 6.18+） | `qosmio/openwrt-ipq`、ImmortalWrt / Lean NSS、`nss-edma-rework`（OpenWrt 23.05 / 24.10） |
| **核心内核模块** | `qca_edma`、`qca_ppe`、`nss_wifi_drv` (`kmod-nss-wifi-drv`)、`ath11k` (`ATH11K_NSS_WIFI`) | `qca_nss_drv`、`ecm` (`qca-nss-ecm`)、`qca_nss_dp`、`qca_nss_drv_bridge_mgr`、`ath11k` (`nss_offload=1`) / `qca_nss_wifi` |
| **有线路由/NAT/PPPoE 加速** | **PPE 硬件引擎**，通过标准 **`fw4` `flowtable ft`** (`flow_offloading_hw='1'`) 卸载 | **NSS 核心**（或 PPE/SFE front-end），通过 **`qca-nss-ecm`** 钩子接管 |
| **Wi-Fi 数据面加速** | **NSS 固件**（12.5 或 11.4 Mesh 版），通过 `nss-wifi-drv` 接管 `ath11k` rings；路由流注册为 `fw4` `flowtable` 的**第二个硬件后端** | **NSS 固件**，通过 `ath11k` (`nss_offload=1`) + `qca-nss-drv` + `ecm` 协同卸载 |
| **Wi-Fi ↔ 有线桥接加速** | `nss-wifi-drv` (`nss_bridge.c`) 使用 **`NFPROTO_BRIDGE` + 独立 conntrack zone (`NSS_BR_ZONE=65535`)**，与 L3 `zone 0` 隔离 | `qca-nss-drv-bridge-mgr` + `ecm` 桥接钩子 |
| **`fw4` `flow_offloading_hw` 要求** | **必须开启（`1`）！** 关闭会同时瘫痪有线 PPE 与无线 NSS 路由加速 | **必须关闭（`0`）！** 开启会导致 `nf_flow_table` 与 `qca-nss-ecm` 抢流冲突 |
| **`bridge-nf-call-iptables/ip6tables`** | **必须保持 `0`**（避免破坏 `NSS_BR_ZONE=65535` 隔离与 PPE switchdev） | **严禁 OpenSplit 主动设为 `1`**（在 `fw4`/`nftables` 下设为 `1` 会拖垮桥接性能并干扰分流） |
| **状态观测路径** | `/proc/net/nf_conntrack` (`HW_OFFLOAD`)、`/sys/kernel/debug/*.ppe/{offload,flows}`、`/sys/kernel/debug/*.nss/{boot,flows}`、`/sys/module/ath11k/parameters/nss_offload` | `/sys/kernel/debug/ecm/ecm_db/{connection_count,defunct_all}`、`/sys/kernel/debug/ecm/ecm_nss_ipv4/*`、`/sys/kernel/debug/qca-nss-drv/stats/{ipv4,ipv6,wifi}` |
| **已知硬件限制** | 不卸载 **NAT66**（Wi-Fi 侧）；不卸载有线侧带 VLAN tag 的**桥接** Wi-Fi 流；`ath11k` 数据路径仅在开机时由 `/etc/init.d/nss-wifi` 一次性绑定（含 120s `/etc/nss-wifi.pending` hang guard） | `ecm_interface_find_route_by_addr()` 默认以 `fwmark=0` 查路由，未打 PBR/mark 补丁的 ECM 版本可能无法卸载带 `fwmark` 的策略路由流 |

### 1.2 OpenSplit 的硬件加速核心设计哲学

OpenSplit 采用**主路由纯三层策略路由（L3 PBR）+ 独立旁路网关分流**架构：
- **直连流量（Direct，通常占日常带宽 80%–95%）**：不打 PBR 标记，走主路由默认 `main` 路由表直出 `wan`/`pppoe-wan` —— **在 PPE+NSS 与 NSS-ECM 两种架构下均为 100% 硬件满速卸载，Wi-Fi NSS 全程无损，主路由 CPU 占用极低（<2%）**。
- **代理/分流流量（Proxy）**：主路由仅在 `inet prerouting mangle` 阶段完成 O(1) 集合匹配并打标，通过 Linux 原生 `ip rule fwmark` 转发给旁路网关，**主路由不运行 TUN、不做 TPROXY/REDIRECT、不进用户态进程**。
- **架构自适应原则**：OpenSplit 在运行时自动探测当前加速栈（`ppe-nss` / `nss-ecm` / `generic`），**绝不粗暴修改 `fw4` `flow_offloading` 开关、绝不卸载或重启 NSS/ECM/Wi-Fi 驱动**。

---

## 2. 为什么传统透明代理与分流工具会破坏 NSS / Wi-Fi NSS？

理解以下六类典型破坏根因，是 OpenSplit 工程实现必须严格遵守的负面清单（Anti-Patterns）：

1. **错误启用 `br_netfilter`（`net.bridge.bridge-nf-call-iptables=1` / `ip6tables=1`）**
   - 开启后，所有二层桥接帧（如 Wi-Fi 客户端访问同局域网 NAS 或有线设备）都会被强行送入三层 Netfilter/nftables 链处理。
   - 在 `openwrt-ppe-nss` 上，`nss_bridge.c` 专门通过 `NFPROTO_BRIDGE` + `NSS_BR_ZONE (65535)` 将桥接流与三层路由流隔离；一旦开启 `bridge-nf-call-iptables=1`，桥接流量会被注入 L3 `zone 0`，不仅拖垮 Wi-Fi 吞吐、绕过 PPE switchdev，还会导致单臂旁路网关回包与桥接 conntrack 冲突从而破坏 NAT。
   - 在 OpenWrt 23.05/24.10 `fw4` + 传统 `qca-nss-ecm` 环境下，开启此选项同样会将大量局域网桥接流量拉回主 CPU。

2. **错配 `fw4` `flow_offloading` / `flow_offloading_hw`**
   - 在 **传统 NSS-ECM** 固件中开启 `flow_offloading` / `flow_offloading_hw`：Linux `nf_flow_table` 与 `qca-nss-ecm` 争夺同一条连接，导致流状态失步、断流或 NSS 卸载失效。
   - 在 **`openwrt-ppe-nss`** 固件中关闭 `flow_offloading_hw`：官方 Wiki 明确指出，有线 PPE 与无线 NSS 路由卸载**共同依赖 `fw4` `flowtable ft`**；关闭后所有路由流量退回 CPU 软转发，单核占满 100%。

3. **在主路由运行 TUN / TPROXY / REDIRECT**
   - `TUN` 虚拟接口或本地透明代理（`TPROXY` / `REDIRECT`）强制报文终结于主路由用户态 socket，数据包无法满足 PPE/NSS 的二三层直通转发条件，彻底废掉硬件加速；同时高吞吐下主 CPU 软中断飙升，连带拖慢同机 Wi-Fi 性能。

4. **粗暴停止/卸载内核模块或无差别清流**
   - 在 `openwrt-ppe-nss` 上，`/etc/init.d/nss-wifi` 明确注释：**`ath11k` 在 probe 时一次性绑定 NSS 数据面，运行时卸载或重载无线驱动会直接导致主板卡死（wedge）**。
   - 在传统 `qca-nss-ecm` 上，停掉 `qca-nss-ecm` 或写入 `front_end_ipv4_stop=1` 会直接关闭全机硬件加速；在每次 GeoIP/GeoSite 更新时无差别执行 `conntrack -F` 或 `defunct_all` 也会造成全网长连接抖动。

5. **非对称 / 三角路由（Triangle Routing）**
   - 当旁路网关与客户端位于同一 `br-lan` 网段，且旁路网关未对流量做 SNAT/MASQUERADE 时：
     - **去程**：`Client → 主路由 (L3 PBR) → 旁路网关`
     - **回程**：`旁路网关 → Client`（同网段二层直达，绕过主路由三层协议栈）
   - 后果：
     - 主路由 `conntrack` 永远只见去程不见回程，TCP 连接停留在半开状态或被 `fw4` 判定 `INVALID` 丢弃；
     - 在 `openwrt-ppe-nss` 上，`nss_flow.c` 与 `qca_ppe` 明确要求内核 `nf_flow_table` 提供**原方向与回程方向双向 offer** 后才下发完整硬件 5 元组规则，单向流永远无法卸载；
     - 在传统 `qca-nss-ecm` 上，非对称连接无法通过双向 conntrack 确认，ECM 拒绝加速或在 TCP 窗口校验时丢包。

6. **在主路由开启 IPv6 NAT66（MASQUERADE）**
   - 在 `openwrt-ppe-nss` 中，`nss_flow.c` 明确拒绝携带 `NF_FLOW_SNAT` / `NF_FLOW_DNAT` 的 IPv6 流（官方 Wiki 明确列出 `Not offloaded: NAT66 to or from Wi-Fi`）。主路由必须使用原生 IPv6 路由转发（PD GUA / ULA），严禁对 LAN/Wi-Fi 流量启用 NAT66。

---

## 3. 工程实现规范：L3 PBR 与 PPE / NSS / ECM 的精确协作

本节定义 OpenSplit 代码与 `docs/ARCHITECTURE.md` 必须遵守的硬性不变量（Invariants）。

### 3.1 `nftables` 规则设计不变量

1. **独立命名空间，绝不侵入 `table inet fw4`**
   - OpenSplit 所有规则必须放入独立表 `table inet opensplit`（及专属集合），**严禁**修改 `table inet fw4` 内的 `flowtable ft`、`forward`、`mangle_prerouting` 等由 `fw4` 生成的链。
   - 这样既保证 `fw4 reload` / `fw4 refresh` 不会覆盖 OpenSplit，也保证 OpenSplit 不会破坏 `openwrt-ppe-nss` 依赖的 `fw4` 硬件 `flowtable ft`（同时遵循 `nss-wifi.uci-defaults` 的经验：避免无必要的 fw4 script include 破坏 `fw4 refresh` 校验）。

2. **统一 `inet` 表 + `prerouting mangle` 钩子（`priority -150`）**
   - 必须挂在 `type filter hook prerouting priority mangle; policy accept;`（即 `priority -150`）：
     - 执行于 `conntrack`（`-200`）之后，确保 `ct state` 与 `ct mark` 可用；
     - 执行于内核路由决策（Routing Decision）之前，确保 `meta mark` (`skb->mark`) 生效于 `ip -4/-6 rule fwmark`；
     - 执行于 `fw4` `forward` 链（`priority 0`，即 `flow offload @ft` 触发点）之前。

3. **Mark 位掩码隔离（Bitmask Isolation）**
   - OpenSplit 必须使用专用掩码区间（例如 `MASK = 0x0000ff00`，`PROXY_MARK = 0x00000100`，`DIRECT_MARK = 0x00000200`，且允许配置覆盖），所有读写均采用掩码位运算，避免与 `mwan3`、`qosify`、`fw4` 等组件常用位冲突。

4. **核心四步流水线与内核级原因**

```nft
table inet opensplit {
    set lan_ifaces        { type ifname; }
    set single_arm_ifaces { type ifname; }
    set bypass_gw_v4      { type ipv4_addr; }
    set bypass_gw_v6      { type ipv6_addr; }
    set bypass_gw_mac     { type ether_addr; }
    set direct_macs       { type ether_addr; }
    set direct_src_v4     { type ipv4_addr; flags interval; }
    set direct_src_v6     { type ipv6_addr; flags interval; }
    set local_v4          { type ipv4_addr; flags interval; auto-merge; }
    set local_v6          { type ipv6_addr; flags interval; auto-merge; }
    set proxy_v4          { type ipv4_addr; flags interval; auto-merge; }
    set proxy_v6          { type ipv6_addr; flags interval; auto-merge; }
    set direct_v4         { type ipv4_addr; flags interval; auto-merge; }
    set direct_v6         { type ipv6_addr; flags interval; auto-merge; }

    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;

        # 1. 仅处理 LAN 客户端入接口，WAN 与独立旁路网关接口零开销直通
        iifname != @lan_ifaces accept

        # 2. 防环路铁律（单臂模式至关重要）：旁路网关自身发出的流量立即放行
        ether saddr @bypass_gw_mac accept
        ip saddr @bypass_gw_v4 accept
        ip6 saddr @bypass_gw_v6 accept

        # 3. LAN-to-LAN / Wi-Fi-to-LAN / 本机 / 组播 / 链路本地 O(1) 早放行
        fib daddr type { local, broadcast, multicast, anycast } accept
        ip daddr @local_v4 accept
        ip6 daddr @local_v6 accept

        # 4. 已建立连接快速恢复 ct mark -> meta mark（PPE flowtable & PBR 命脉！）
        #    4a. 已判定为直连的连接，直接放行，跳过大集合查询
        ct mark & 0x0000ff00 == 0x00000200 accept
        #    4b. 已判定为旁路的连接，必须将 ct mark 恢复至 skb->mark！
        ct mark & 0x0000ff00 == 0x00000100 meta mark set (meta mark & 0xffff00ff) | 0x00000100 accept

        # 5. 按设备直连绕过（优先 MAC，稳定覆盖 IPv6 隐私临时地址与 PD 变动）
        ether saddr @direct_macs ct mark set (ct mark & 0xffff00ff) | 0x00000200 accept
        ip saddr @direct_src_v4 ct mark set (ct mark & 0xffff00ff) | 0x00000200 accept
        ip6 saddr @direct_src_v6 ct mark set (ct mark & 0xffff00ff) | 0x00000200 accept

        # 6. 首包 GeoIP / GeoSite / 自定义规则分流（以 bypass-cn 或 proxy-list 模式为例）
        #    命中直连集合 -> 记 DIRECT_MARK 并 accept
        ip daddr @direct_v4 ct mark set (ct mark & 0xffff00ff) | 0x00000200 accept
        ip6 daddr @direct_v6 ct mark set (ct mark & 0xffff00ff) | 0x00000200 accept

        #    命中代理集合（或绕过大陆模式下的默认兜底）-> 同时写 meta mark 与 ct mark
        ip daddr @proxy_v4 meta mark set (meta mark & 0xffff00ff) | 0x00000100 ct mark set (ct mark & 0xffff00ff) | 0x00000100 accept
        ip6 daddr @proxy_v6 meta mark set (meta mark & 0xffff00ff) | 0x00000100 ct mark set (ct mark & 0xffff00ff) | 0x00000100 accept
    }

    # 7. 单臂 IPv6 专项：阻断内核在同接口转发时发出的 ICMPv6 Redirect (Type 137)
    chain output {
        type filter hook output priority filter; policy accept;
        oifname @single_arm_ifaces icmpv6 type nd-redirect drop
    }
}
```

> **为什么 Step 4b（`ct mark` 恢复到 `meta mark`）对 `openwrt-ppe-nss` 与 `qca-nss-ecm` 都至关重要？**
> - **对 `openwrt-ppe-nss` (`fw4` `flowtable ft`)**：Linux 内核 `net/netfilter/nft_flow_offload.c` 中的 `nft_flow_route()` 在 `forward` 链为流构建硬件卸载路由时，会显式执行 `fl.u.ip4.flowi4_mark = pkt->skb->mark`（IPv6 为 `flowi6_mark`）。如果只在首包设了 `ct mark` 而在后续建立连接的包未将 `ct mark` 恢复到 `meta mark`（即 `skb->mark`），则进入 `flow offload @ft` 时 `skb->mark == 0`，硬件流表会错误缓存成默认 WAN 路由，引发**旁路泄露**！
> - **对 `qca-nss-ecm`**：连接级标记保存在 `nf_conn->mark`（`ct mark`），`ecm_classifier_mark` 可读取该标记；同时回退 slow-path 的包通过 `meta mark` 持续命中 `ip rule fwmark`，保证全生命周期路由一致。
> - **对性能**：带 `DIRECT_MARK` / `PROXY_MARK` 的已建立连接在 Step 4 直接 O(1) 结束，**永不重复查找上万条 GeoIP/GeoSite CIDR 集合**；对于成功进入 PPE/NSS 硬件卸载的流，后续数据包更是直接绕过整个 `prerouting` 链。

### 3.2 策略路由规则（`ip rule` & `ip route`）

```sh
# IPv4 策略路由（表号如 100，优先级如 1000）
ip -4 rule add fwmark 0x00000100/0x0000ff00 lookup 100 pref 1000
ip -4 route replace default via <BYPASS_GW_V4> dev <BYPASS_DEV> table 100

# IPv6 策略路由（推荐使用 fe80:: 链路本地地址 + 显式 dev，或稳定 ULA）
ip -6 rule add fwmark 0x00000100/0x0000ff00 lookup 100 pref 1000
ip -6 route replace default via <BYPASS_GW_V6> dev <BYPASS_DEV> table 100
```

**`@local_v4` / `@local_v6` 必含保留网段（防止局域网与私网被误打标）：**
- IPv4：`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`、`224.0.0.0/4`、`240.0.0.0/4`
- IPv6：`::/128`、`::1/128`、`fc00::/7`、`fe80::/10`、`ff00::/8`、**以及当前所有 LAN 接口动态获得的 IPv6 PD GUA 前缀**（由 `netifd` hotplug 同步维护）。

### 3.3 两类架构下 PBR 流量的硬件卸载行为说明

1. **`openwrt-ppe-nss` (`qca_ppe` + `nss-wifi-drv`)**：
   - **直连流（`br-lan` ↔ `wan`/`pppoe-wan`）**：100% 硬件卸载（有线走 PPE，Wi-Fi 走 NSS 固件）。
   - **独立接口/VLAN 旁路流**：
     - Leg 1（`Client [Wi-Fi/LAN] → 主路由 → 旁路接口`）：只要旁路接口归属某个 `fw4` zone，`fw4` 自动将其底层设备加入 `flowtable ft` 的 `devices`；配合 Step 4b 恢复的 `skb->mark`，`nft_flow_route()` 正确解析至旁路网关，双向对称后 Leg 1 同样可被 PPE / NSS Wi-Fi 硬件卸载。
     - Leg 2（`旁路接口 → 主路由 → wan`）：普通路由流，100% 由 PPE 硬件卸载。
   - **单臂同网段旁路流（`br-lan → br-lan`）**：
     - Leg 2（`旁路网关 → 主路由 → wan`）：100% PPE 硬件卸载。
     - Leg 1（`Client → 主路由 → 同 br-lan 旁路网关`）：因入出接口均为 `br-lan`（hairpin L3 路由），部分流会由软件 flowtable 或内核路径转发；只要旁路网关开启 SNAT 且主路由禁用 Redirect，连接完全稳定且不影响直连流量与 Leg 2 的硬件满速卸载。
2. **传统 `qca-nss-ecm`**：
   - **直连流**：100% 由 ECM 卸载至 NSS 硬件。
   - **旁路流**：取决于具体固件的 `qca-nss-ecm` 是否包含 PBR / `ecm_classifier_mark` 路由查找补丁。由于标准 `ecm_interface_find_route_by_addr_ipv4()` 以 `fwmark=0` 查路由，若用户发现“代理流量前几个包走旁路由、随后被 ECM 拉回主路由直连”，属于固件 ECM 不支持 `fwmark` 卸载；此时可排查是否启用了 `ecm_classifier_mark`，或在独立旁路网段上核查 ECM 加速行为，绝不可直接停掉全机 NSS。

---

## 4. Sysctl 安全规范与拓扑不变量

### 4.1 全局安全红线（所有拓扑强制遵守）

| Sysctl 参数 | 推荐 / 安全值 | 说明 |
|---|---|---|
| `net.bridge.bridge-nf-call-iptables` | **`0`**（OpenSplit 严禁置 `1`） | 防止 L2 桥接包进入 L3 Netfilter；保护 `openwrt-ppe-nss` 的 `NSS_BR_ZONE=65535` 与 PPE switchdev |
| `net.bridge.bridge-nf-call-ip6tables` | **`0`**（OpenSplit 严禁置 `1`） | 同上（IPv6 桥接流量） |
| `net.bridge.bridge-nf-call-arptables` | **`0`** | 避免 ARP 桥接帧触发额外过滤开销 |
| `net.ipv4.ip_forward` | **`1`** | 必须开启 L3 路由转发 |
| `net.ipv6.conf.all.forwarding` | **`1`** | 必须开启 IPv6 路由转发 |

### 4.2 单臂同网段拓扑专属 Sysctl（仅当旁路网关位于 `br-lan` 等同网段接口时自动应用）

设单臂接口为 `<LAN_DEV>`（通常为 `br-lan`）：

```sh
# 1. 禁止向 LAN 客户端发送或接受 ICMP Redirect（防止触发三角路由绕过 OpenSplit）
sysctl -w net.ipv4.conf.all.send_redirects=0
sysctl -w net.ipv4.conf.default.send_redirects=0
sysctl -w net.ipv4.conf.<LAN_DEV>.send_redirects=0
sysctl -w net.ipv4.conf.all.accept_redirects=0
sysctl -w net.ipv4.conf.<LAN_DEV>.accept_redirects=0
sysctl -w net.ipv6.conf.all.accept_redirects=0
sysctl -w net.ipv6.conf.<LAN_DEV>.accept_redirects=0

# 2. 宽松反向路径过滤 + 路由校验携带 fwmark（避免单臂 PBR 合法包被 RPF 丢弃）
sysctl -w net.ipv4.conf.all.rp_filter=2
sysctl -w net.ipv4.conf.<LAN_DEV>.rp_filter=2
sysctl -w net.ipv4.conf.all.src_valid_mark=1
sysctl -w net.ipv4.conf.<LAN_DEV>.src_valid_mark=1
```

> **IPv6 补充说明**：Linux 内核没有 `net.ipv6.conf.*.send_redirects` 参数，因此单臂模式**必须同时配合** 3.1 节中的 `output` 链规则 `oifname @single_arm_ifaces icmpv6 type nd-redirect drop`！

> **Sysctl 写入规范**：OpenSplit 如需持久化 sysctl，应写入独立文件 `/etc/sysctl.d/90-opensplit.conf` 并通过 `sysctl -p` 生效，绝不修改 `/etc/sysctl.d/qca-nss-ecm.conf` 或系统默认文件；退出/切换回独立接口拓扑时应清理对应单臂配置。

---

## 5. IPv6 专项工程规范

1. **下一跳（Next-Hop）地址选型优先级**
   - **优先推荐：链路本地地址（Link-Local `fe80::...`）+ 显式出口 `dev <iface>`**
     - 例：`ip -6 route replace default via fe80::2e0:4cff:fe68:1234 dev lan4 table 100`
     - 优点：永久固定，**完全免疫运营商 PPPoE 重拨导致的 IPv6 PD 前缀变更**。
   - **次选：静态 ULA 地址（如 `fd00:10:10::2`）**
     - 优点：同样不受公网 PD 变化影响，且在跨三层路由或调试时更易读。
   - **不推荐：运营商动态 GUA 地址**
     - 每次拨号前缀变动均会导致 `table 100` 下一跳失效。

2. **IPv6 PD 前缀动态变动处理**
   - 在 `/etc/hotplug.d/iface/95-opensplit` 中监听 `wan6` / `lan` 的 `ifup`、`ifupdate` 事件：
     - 自动读取 `lan` 当前绑定的 IPv6 GUA 前缀（通过 `ubus call network.interface.lan status` 的 `ipv6-prefix-assignment` / `ipv6-address`）并原子刷新 `table inet opensplit` 中的 `@local_v6` 集合，防止 LAN 设备间通过公网 GUA 互访时被错误分流到旁路由。
     - 校验 `table 100` 的 IPv6 路由是否仍有效（若网关使用 GUA 或接口曾 down/up 导致路由丢失，自动重挂）。

3. **按设备直连绕过必须以 MAC (`ether saddr`) 为主**
   - 现代终端（iOS / Android / macOS / Windows）默认开启 IPv6 隐私扩展（RFC 8981），临时 GUA 地址每隔数小时变化一次；仅按 IP 配置设备直连会导致 IPv6 绕过失效。
   - 在直连二层域（`br-lan`）中，OpenSplit 在 `inet prerouting` 阶段用 `ether saddr @direct_macs` 一次性精准覆盖该设备的 **IPv4 与全部 IPv6 地址（SLAAC 临时地址、固定 GUA、ULA）**。
   - **边界说明**：
     - 若终端连接 Wi-Fi 时开启了“私有 Wi-Fi 地址 / 随机 MAC”，用户在文档与 UI 中应被提示针对自家 SSID 关闭随机 MAC 或使用固定随机 MAC；
     - 若终端位于下游二级路由器之后（经过三层转发，源 MAC 被替换为二级路由器 MAC），则提供 IPv4/IPv6 网段或固定 IP 集合（`@direct_src_v4` / `@direct_src_v6`）作为补充。

4. **严禁主路由侧启用 NAT66**
   - 保护端到端 IPv6 连通性，并避免触发 `openwrt-ppe-nss` (`nss_flow.c`) 拒绝 Wi-Fi IPv6 硬件卸载的限制。

---

## 6. 安全故障切换（Failover / Failback）与陈旧流清理规范

当健康检查检测到旁路网关不可达（Failover：切回主路由直连）或恢复可用（Failback：切回旁路分流）时，必须严格遵守 **“先切控制面、再精准清流、绝不动驱动”** 三原则。

### 6.1 Failover（旁路网关宕机 → 自动切直连）执行步骤

1. **原子切换控制面（毫秒级止损）**
   - 删除指向 `table 100` 的策略路由规则（或将其旁路路由表置空/禁用 nftables 打标开关）：
     ```sh
     ip -4 rule del fwmark 0x00000100/0x0000ff00 lookup 100 2>/dev/null
     ip -6 rule del fwmark 0x00000100/0x0000ff00 lookup 100 2>/dev/null
     ```
   - 同步通过原子标志或 nftables 规则切换停止对新连接打 `PROXY_MARK`。
2. **精准清理指向故障网关的存量流（首选）**
   - 仅删除携带 OpenSplit `PROXY_MARK` 的 conntrack 条目，**完全保留正在硬件加速的直连 WAN 流与局域网流**：
     ```sh
     conntrack -f ipv4 -D --mark 0x00000100/0x0000ff00 2>/dev/null
     conntrack -f ipv6 -D --mark 0x00000100/0x0000ff00 2>/dev/null
     ```
   - **双架构底层行为验证**：
     - **`openwrt-ppe-nss` (Linux 6.18+)**：Linux 6.4+ 原生支持对 `[OFFLOAD]` 状态 conntrack 执行 `conntrack -D`（不会触发旧内核的 `EBUSY`）；删除 conntrack 会触发 `flow_offload_teardown()`，自动向 `qca_ppe` 与 `nss-wifi-drv`（`nss_flow.c` `case FLOW_CLS_DESTROY`）下发硬件规则拆除指令，随后客户端重传的新包立即走主路由 WAN 直连并重新硬件卸载！
     - **传统 `qca-nss-ecm`**：`conntrack -D` 触发 `IPCT_DESTROY` 事件，`ecm_conntrack_notifier` 捕获后精准将该连接的 ECM/NSS 硬件流置为 defunct，其他直连加速流毫发无损！
3. **兜底策略（仅当 `conntrack` 工具不可用或仍有残留僵尸流时触发）**
   - **传统 `qca-nss-ecm` 兜底**：若 `/sys/kernel/debug/ecm/ecm_db/defunct_all` 存在，可执行：
     ```sh
     echo 1 > /sys/kernel/debug/ecm/ecm_db/defunct_all
     ```
     该操作仅将当前 ECM 硬件表项标记过期并退回慢路径重建，**不会停止 ECM、不会卸载内核模块、不会影响 Wi-Fi NSS 关联**。
   - **`openwrt-ppe-nss` 兜底**：
     - **注意**：Linux `nftables` **不存在 `nft flush flowtable` 命令**，代码严禁尝试执行该命令；
     - 严禁执行 `nft flush ruleset`（会清空 `fw4`）或重启 `/etc/init.d/nss-wifi`！
     - 因此 OpenSplit 的打包依赖或运行时自检应将 `conntrack` 列为强烈推荐依赖；若未安装 `conntrack`，Failover 后硬件表项将在 30 秒空闲超时后自动回收，并在日志中告警提示安装 `conntrack`。

### 6.2 Failback（旁路网关恢复 → 自动切回分流）执行步骤

1. 先恢复 `table 100` 路由表与 `ip -4/-6 rule fwmark ... lookup 100`，再恢复 `table inet opensplit` 打标规则（防竞态黑洞）。
2. 默认采用**温和恢复**（新建连接立即切回旁路，不打断正在进行的直连大下载/视频会议）；若用户开启了“Failback 强制切回长连接”选项，可仅按需清理指定状态或仅清理带临时标记的流，**严禁在 Failback 时盲目 `conntrack -F` 或 `defunct_all`**。

### 6.3 绝对禁止的危险操作清单

- **禁止** `/etc/init.d/qca-nss-ecm stop` 或 `rmmod ecm` / `rmmod qca_nss_drv`
- **禁止** 写入 `/sys/kernel/debug/ecm/front_end_ipv4_stop` 或 `front_end_ipv6_stop`
- **禁止** 重启 `/etc/init.d/nss-wifi` 或 `rmmod ath11k` / `ath11k_ahb`（会导致主板死机！）
- **禁止** 修改 `uci firewall.@defaults[0].flow_offloading*` 后静默重启防火墙
- **禁止** 执行 `nft flush ruleset`

---

## 7. 运行时加速架构探测与健康自检规范

OpenSplit 的守护进程、CLI（如 `opensplit doctor` / `opensplit status`）与 LuCI 页面应实现以下标准化探测逻辑。

### 7.1 自动识别加速栈（Detection Algorithm）

```sh
detect_offload_stack() {
    # 1. 检测上游 PPE + NSS Wi-Fi (JuliusBairaktaris/openwrt-ppe-nss 等)
    if ls /sys/kernel/debug/*.ppe/offload >/dev/null 2>&1 \
       || [ -d /sys/module/nss_wifi_drv ] \
       || [ -d /sys/module/qca_ppe ] \
       || ls /sys/kernel/debug/*.nss/boot >/dev/null 2>&1; then
        echo "ppe-nss"
        return 0
    fi

    # 2. 检测传统高通 NSS-ECM (qosmio / ImmortalWrt / Lean / edma-nss)
    if [ -d /sys/kernel/debug/ecm ] \
       || [ -d /sys/module/ecm ] \
       || [ -d /sys/module/qca_nss_drv ]; then
        echo "nss-ecm"
        return 0
    fi

    # 3. 通用 OpenWrt (无高通 NSS/PPE)
    echo "generic"
}
```

### 7.2 健康检查项矩阵（Doctor Checks）

| 检查项 | 适用架构 | 探测方式 | 预期健康状态 | 异常级别与处理建议 |
|---|---|---|---|---|
| **`debugfs` 挂载** | `ppe-nss` / `nss-ecm` | `mountpoint -q /sys/kernel/debug` | 已挂载 | `INFO`：提示可执行 `mount -t debugfs none /sys/kernel/debug` 以读取硬件统计 |
| **`fw4` 硬件流表开关** | `ppe-nss` | `uci -q get firewall.@defaults[0].flow_offloading_hw` | **`1`**（且 `flow_offloading='1'`） | **`ERROR`**：有线 PPE 与 Wi-Fi NSS 路由加速未启用，提示开启 |
| **`fw4` 流表冲突检测** | `nss-ecm` | `uci -q get firewall.@defaults[0].flow_offloading` 与 `flow_offloading_hw` | 均为 **`0`**（或未设置） | **`ERROR`**：`nf_flow_table` 与 `qca-nss-ecm` 冲突，提示关闭 `fw4` 流卸载 |
| **Wi-Fi NSS 驱动状态** | `ppe-nss` | `/sys/module/ath11k/parameters/nss_offload` == `1` 且 `/sys/kernel/debug/*.nss/boot` == `1` 且无过期 `/etc/nss-wifi.pending` | 全部满足 | `WARN`：若存在 `/etc/nss-wifi.pending`（且开机 >120s），提示上次 NSS 启动触发了 hang guard，已回退 host 路径 |
| **Wi-Fi NSS 驱动状态** | `nss-ecm` | `/sys/module/ath11k/parameters/nss_offload` == `1` 或 `/sys/kernel/debug/qca-nss-drv/stats/wifi` 存在 | 存在且计数正常 | `INFO/WARN`：说明当前固件未启用或未加载 Wi-Fi NSS 补丁 |
| **Bridge Netfilter 安全** | 全部 | `sysctl -n net.bridge.bridge-nf-call-iptables` / `ip6tables`（如存在） | **`0`** | `ppe-nss` 为 **`ERROR`**；`nss-ecm`+`fw4` 为 `WARN` |
| **NAT66 冲突检测** | `ppe-nss` | 检查 `nft list table inet fw4` 是否含 IPv6 `masquerade` | 无 NAT66 | `WARN`：NAT66 会导致 Wi-Fi IPv6 流无法被 NSS 固件卸载 |
| **单臂 Sysctl 校验** | 单臂拓扑 | `send_redirects=0`、`accept_redirects=0`、`rp_filter=2/0`、`src_valid_mark=1`、IPv6 `nd-redirect` 丢弃规则 | 全部满足 | **`ERROR`**（可由 OpenSplit 启动时自动应用并二次校验） |
| **`conntrack` CLI 检查** | 全部 | `command -v conntrack` | 已安装 | `WARN`：未安装 `conntrack` 会导致 Failover 时无法按 `ct mark` 精准清流 |

---

## 8. 用户部署指南：拓扑选择与旁路网关配置

### 8.1 拓扑对比与选型建议

| 特性 | 方案 A：独立网口 / 独立 VLAN 旁路网关（**强烈推荐**） | 方案 B：同网段单臂旁路网关（`br-lan`） |
|---|---|---|
| **布线要求** | 旁路网关直连主路由独立物理口（如 `lan4`）或独立 VLAN | 旁路网关与客户端接在同一局域网/交换机（`br-lan`） |
| **三角路由风险** | **天然为零** | 高（强依赖主路由禁 Redirect + 旁路由 SNAT） |
| **主路由 Sysctl 侵入** | **零修改** | 需修改 `send_redirects`、`rp_filter`、`src_valid_mark` |
| **PPE + NSS Wi-Fi 卸载完整度** | **最高**（直连 + Leg 1 + Leg 2 均可硬件卸载） | 良好（直连 100% 卸载 + Leg 2 卸载；Leg 1 为同口 hairpin） |
| **推荐指数** | ⭐⭐⭐⭐⭐（首选，最纯净稳健） | ⭐⭐⭐⭐（适合无法拉独立线的家庭环境） |

---

### 8.2 方案 A（推荐）：独立网口 / 独立 VLAN 部署步骤

假设主路由为运行 `openwrt-ppe-nss` 或传统 NSS 固件的 Xiaomi AX3600 / MX4300，将物理口 `lan4` 独立出来直连旁路网关（x86 / 树莓派 / 软路由）：

> **提示**：在 `openwrt-ppe-nss` 上，直接划出独立**无 VLAN tag 的 DSA 物理口（如 `lan4`）**给旁路网关是最优实践（无任何 VLAN tag 额外开销，且自动享受 PPE/NSS 路由卸载）。若只能单线复用，则新建独立路由型 VLAN 子接口（如 `lan4.100`），同样可经由 `fw4` `flowtable` 卸载。

#### 步骤 1：主路由网络配置（`/etc/config/network`）

1. 将 `lan4` 从 `br-lan` 的 `ports` 列表中移除（其余 `lan1`~`lan3` 与 Wi-Fi 留在 `br-lan`）。
2. 新建 `bypass` 独立接口（静态 IPv4 + 静态 ULA IPv6）：

```uci
config interface 'bypass'
    option proto 'static'
    option device 'lan4'
    option ipaddr '10.10.10.1'
    option netmask '255.255.255.252'
    option ip6addr 'fd00:10:10::1/64'
```

#### 步骤 2：主路由防火墙配置（`/etc/config/firewall`）

新建 `bypass` zone 并允许 `lan -> bypass` 与 `bypass -> wan` 转发（**无需开启** `masq` 在 `bypass` zone 上，由 `wan` zone 统一做 IPv4 NAT 即可）：

```uci
config zone
    option name 'bypass'
    list network 'bypass'
    option input 'ACCEPT'
    option output 'ACCEPT'
    option forward 'REJECT'

config forwarding
    option src 'lan'
    option dest 'bypass'

config forwarding
    option src 'bypass'
    option dest 'wan'
```

> **重要**：
> - 在 `openwrt-ppe-nss` 上，`fw4` 会自动把 `bypass` zone 对应的 `lan4` 设备加入 `flowtable ft`，使 `br-lan ↔ lan4`（含 Wi-Fi）与 `lan4 ↔ wan` 同时享受硬件卸载。
> - 若旁路网关采用用户态代理（sing-box / mihomo / Clash 等）以旁路由自身 IP 发起外网连接，主路由的 `wan` zone 负责对外网出向 NAT，无需在旁路由重复做不必要的双层 NAT；若旁路网关存在三层直转发（或开启 TUN 转发），则旁路由出口开启 IPv4 SNAT/MASQUERADE（见 8.4 节）即可确保无回程问题。

#### 步骤 3：旁路网关网络配置
- 接入主路由 `lan4` 的接口配置：
  - IPv4：`10.10.10.2/30`，默认网关：`10.10.10.1`
  - IPv6：`fd00:10:10::2/64`（若旁路网关需要公网 IPv6 出网，可从主路由委派子前缀或在旁路由开启代理直出），默认网关：`fd00:10:10::1`（或主路由 `lan4` 的 `fe80::` 链路本地地址）
- 在 OpenSplit 中配置：
  - 旁路网关 IPv4：`10.10.10.2`，出接口：`lan4`
  - 旁路网关 IPv6：`fd00:10:10::2`（或旁路由 `lan4` 侧的 `fe80::...`），出接口：`lan4`
  - 拓扑模式：`dedicated`（独立接口）

---

### 8.3 方案 B：同网段单臂旁路网关部署步骤（`br-lan`）

假设主路由 `br-lan` 为 `192.168.1.1/24`，旁路网关也在 `br-lan` 上，固定 IP 为 `192.168.1.2/24`（MAC 如 `aa:bb:cc:dd:ee:ff`，链路本地 IPv6 如 `fe80::a8bb:ccff:fedd:eeff`）。

1. **主路由侧**：
   - 确认 `firewall` 中 `lan` zone 的 `option forward 'ACCEPT'`（OpenWrt 默认即为 `ACCEPT`）。
   - 在 OpenSplit 中选择拓扑模式为 `single-arm`，填写旁路网关 IPv4 (`192.168.1.2`)、IPv6 (`fe80::...` + `dev br-lan`) 与 MAC (`aa:bb:cc:dd:ee:ff`)。
   - OpenSplit 启动时会自动应用 4.2 节的全部单臂 Sysctl（禁 `send_redirects`/`accept_redirects`、`rp_filter=2`、`src_valid_mark=1`），并在 `table inet opensplit` 的 `prerouting` 最前放行旁路网关源 IP/MAC、在 `output` 丢弃 `br-lan` 的 `icmpv6 nd-redirect`。
2. **旁路网关侧（关键！防三角路由）**：
   - 旁路网关关闭 DHCP 服务器（仍由主路由统一分配 DHCP/DNS/网关 `192.168.1.1`）。
   - 旁路网关默认网关指向主路由 `192.168.1.1`（IPv6 指向主路由 `br-lan` 的 `fe80::...`）。
   - **旁路网关必须开启 SNAT / MASQUERADE**（见 8.4 节）或让所有进入旁路网关的流量均由本地代理进程（TPROXY/TUN/Redirect）接管并以旁路网关自身地址回源出网，**绝不允许旁路网关直接以原始客户端 IP 转发或直接回复客户端而不经过主路由**！

---

### 8.4 旁路网关 SNAT / MASQUERADE 配置参考

如果旁路网关同样运行 OpenWrt（`fw4`）或标准 Linux（`nftables`），在单臂同网段拓扑下，若旁路由存在任何“非代理终结、直接三层转发回主路由”的流量，请务必在旁路网关的 LAN/出向接口启用 IPv4 动态伪装（MASQUERADE）：

- **OpenWrt 旁路网关（LuCI / UCI）**：
  - LuCI：`网络 → 防火墙 → 常规设置 → lan 区域 → 勾选“IP 动态伪装 (Masquerading)”`（仅单臂模式旁路由需要；注意是在**旁路网关**上勾选，不是在主路由的 `lan` 上勾选！）。
  - 或 UCI 命令（在**旁路网关**执行）：
    ```sh
    uci set firewall.@zone[0].masq='1'
    uci commit firewall && /etc/init.d/firewall restart
    ```
- **通用 Linux 旁路网关（`nftables`）**：
  ```nft
  table ip bypass_nat {
      chain postrouting {
          type nat hook postrouting priority srcnat; policy accept;
          oifname "eth0" masquerade
      }
  }
  ```
- **IPv6 单臂特别提示**：
  - 旁路网关运行代理软件（如 sing-box / mihomo 的 TPROXY/TUN）时，代理进程以旁路由自身 IPv6 地址（`fd00:...` 或自身 GUA）发起出站连接，回程天然返回旁路由再由本地 socket 送回原连接，**无需在主路由或旁路由上盲目做 NAT66**。若旁路由确实存在需经主路由回流的纯三层直转发 IPv6 流，强烈建议升级为 **方案 A（独立接口/VLAN）**，从根源上消除单臂 IPv6 转发的三角路由问题。

---

## 9. 实机验证指南：确认 NSS 与 Wi-Fi NSS 加速持续生效

部署 OpenSplit 后，请按以下清单在主路由 SSH 中逐项验证（先确保 `debugfs` 已挂载）：

```sh
mount -t debugfs none /sys/kernel/debug 2>/dev/null
```

### 9.1 架构 A 验证：`JuliusBairaktaris/openwrt-ppe-nss` (`ppe-nss`)

1. **确认硬件流卸载与 Wi-Fi NSS 已就绪**：
   ```sh
   uci get firewall.@defaults[0].flow_offloading      # 必须为 1
   uci get firewall.@defaults[0].flow_offloading_hw   # 必须为 1
   cat /sys/module/ath11k/parameters/nss_offload      # 必须为 1
   cat /sys/kernel/debug/*.nss/boot                   # 必须为 1
   ls -la /etc/nss-wifi.pending 2>/dev/null           # 开机 2 分钟后应不存在
   sysctl net.bridge.bridge-nf-call-iptables net.bridge.bridge-nf-call-ip6tables 2>/dev/null
   # 若存在，均应为 0
   ```

2. **验证直连流量（含 Wi-Fi 客户端）100% 硬件加速**：
   - 使用 Wi-Fi 6 客户端（5 GHz）或有线 PC 进行高速直连下载/测速（如国内测速节点或局域网 iperf3）。
   - 同时在主路由观察：
     ```sh
     grep -c HW_OFFLOAD /proc/net/nf_conntrack      # 数值应明显大于 0 且随活跃流增加
     cat /sys/kernel/debug/*.ppe/offload            # 查看 PPE 已卸载流计数增长、reject 不异常暴增
     cat /sys/kernel/debug/*.nss/flows              # Wi-Fi 测速期间应看到对应客户端 IP 的活跃流！
     top -n 1 | head -n 5                           # 千兆测速时路由器总 CPU 占用通常仅 1%~5%
     ```
   - 注意区分：`/proc/net/nf_conntrack` 中显示 `[HW_OFFLOAD]` 才是真正进入 PPE/NSS 硬件卸载；若只有 `[OFFLOAD]` 而无 `[HW_OFFLOAD]` 则仅走了软件流表。

3. **验证分流生效 + 旁路健康**：
   ```sh
   nft list table inet opensplit | head -n 50       # 确认规则已加载且计数器递增
   ip -4 rule show; ip -4 route show table 100      # 确认 IPv4 PBR 生效
   ip -6 rule show; ip -6 route show table 100      # 确认 IPv6 PBR 生效
   ```

4. **验证 Failover 故障切换不伤 NSS / Wi-Fi**：
   - 拔掉旁路网关网线（或停掉旁路由网络），等待 OpenSplit 健康检查触发 Failover：
     - 确认客户端直连与原本走旁路的网站均自动切回主路由 WAN 恢复访问；
     - 再次检查 `cat /sys/kernel/debug/*.nss/boot` 仍为 `1`、`cat /sys/module/ath11k/parameters/nss_offload` 仍为 `1`，Wi-Fi 未断线、直连测速依旧硬件满速卸载！

---

### 9.2 架构 B 验证：传统 `qca-nss-ecm` 固件（Qosmio / ImmortalWrt / Lean NSS）

1. **确认 ECM 与 NSS 驱动正常且无 `fw4` 冲突**：
   ```sh
   uci get firewall.@defaults[0].flow_offloading 2>/dev/null     # 应为 0 或未设置
   uci get firewall.@defaults[0].flow_offloading_hw 2>/dev/null  # 应为 0 或未设置
   lsmod | grep -E 'ecm|qca_nss|ath11k'
   cat /sys/module/ath11k/parameters/nss_offload 2>/dev/null     # 若支持 Wi-Fi NSS 应为 1
   ```

2. **验证直连与 Wi-Fi NSS 硬件加速计数持续增长**：
   ```sh
   cat /sys/kernel/debug/ecm/ecm_db/connection_count
   cat /sys/kernel/debug/ecm/ecm_nss_ipv4/accelerated_count 2>/dev/null \
     || cat /sys/kernel/debug/ecm/ecm_nss_ipv4/tcp_accelerated_count 2>/dev/null
   cat /sys/kernel/debug/qca-nss-drv/stats/ipv4 | grep -E 'rx_pkts|tx_pkts|accelerated'
   cat /sys/kernel/debug/qca-nss-drv/stats/ipv6 | grep -E 'rx_pkts|tx_pkts|accelerated'
   cat /sys/kernel/debug/qca-nss-drv/stats/wifi 2>/dev/null | head -n 30
   ```
   - 测速前后连续查看上述计数，`ipv4`/`ipv6`/`wifi` 的 `rx_pkts`/`tx_pkts` 应高速增长，且主路由 `top` 中 `sirq` 保持低位。

3. **验证 Failover 后 ECM 依旧活跃**：
   - 触发一次 Failover 后，检查 `lsmod | grep ecm` 仍在运行，`/sys/kernel/debug/ecm/ecm_db/connection_count` 在新建直连连接后迅速回升，说明精准清流未破坏 ECM 引擎。

---

## 10. 常见排障速查表

| 现象 | 最可能原因 | 排查与修复 |
|---|---|---|
| `openwrt-ppe-nss` 下直连测速单核 CPU 100%，`HW_OFFLOAD` 为 0 | `flow_offloading_hw` 被误关闭 | 开启 `flow_offloading='1'` 与 `flow_offloading_hw='1'` 并重启 `firewall` |
| `openwrt-ppe-nss` 下 Wi-Fi 测速不走 NSS，`*.nss/flows` 为空 | 1) 开机触发了 `/etc/nss-wifi.pending` hang guard；2) 开了 NAT66；3) 有线侧带 VLAN tag 的桥接流 | 检查 `logread -e nss-wifi` 与 `/etc/nss-wifi.pending`；关闭 NAT66；改用无 tag 独立口 |
| 单臂旁路由开启后网页打不开或连接几秒后卡死 | 旁路网关未开 SNAT，或主路由未禁 `send_redirects` / 未丢弃 IPv6 `nd-redirect`，发生三角路由 | 在旁路网关开启 MASQUERADE；检查主路由单臂 sysctl 与 `output` 链 `nd-redirect drop` |
| 单臂旁路由导致全网断网、主路由 CPU 暴涨 | `prerouting` 漏放行旁路网关源 IP/MAC，触发主路由↔旁路由路由环路 | 核对 `@bypass_gw_mac` / `@bypass_gw_v4` / `@bypass_gw_v6` 是否在 `prerouting` 最前 `accept` |
| `openwrt-ppe-nss` 下代理流量首包走旁路由、随后突然切回主路由直连 | `prerouting` 未把 `ct mark` 恢复到 `meta mark`，导致 `nft_flow_route()` 查到默认 WAN 路由 | 确保已建立连接执行 `ct mark -> meta mark` 恢复规则（见 3.1 节 Step 4b） |
| 传统 `nss-ecm` 下代理流量首包走旁路由、随后切回主路由直连 | 固件 `qca-nss-ecm` 不带 `fwmark` 路由补丁，`ecm_interface_find_route_by_addr()` 按主表卸载了流 | 检查固件是否支持 `ecm_classifier_mark` 或升级至 `openwrt-ppe-nss` 架构 |
| IPv6 设备配置直连绕过后依然走旁路由 | 仅按 IP 匹配，设备启用了 IPv6 隐私临时地址 | 改用 MAC 地址（`ether saddr @direct_macs`）配置直连，并在终端关闭该 Wi-Fi 的随机 MAC |
| 旁路由宕机后 Failover 需等 30 秒才恢复旧网页 | 主路由未安装 `conntrack` 工具，无法按 mark 立即拆流 | 执行 `apk add conntrack`（OpenWrt main）或 `opkg install conntrack`（23.05/24.10） |
