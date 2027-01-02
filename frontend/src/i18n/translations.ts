export const ZH_CN: Record<string, string> = {
  // Navigation & shell
  "OpenSplit": "OpenSplit",
  "Overview": "概览",
  "General": "常规设置",
  "Gateways": "旁路网关",
  "Split Rules": "分流规则",
  "Direct Devices": "直连设备",
  "Preview Mode (Mock Data)": "预览模式（模拟数据）",
  "Theme": "主题",
  "Auto": "跟随系统",
  "Light": "浅色",
  "Dark": "深色",
  "Language": "语言",
  "Unsaved changes": "有未保存的更改",
  "Save": "暂存",
  "Save & Apply": "保存并应用",
  "Discard": "放弃更改",
  "Cancel": "取消",
  "Confirm": "确认",
  "Delete": "删除",
  "Edit": "编辑",
  "Close": "关闭",
  "Add": "添加",
  "Refresh": "刷新",
  "Loading OpenSplit...": "正在加载 OpenSplit...",
  "Configuration saved and applied.": "配置已保存并应用。",
  "Configuration saved.": "配置已暂存。",
  "Changes discarded.": "已放弃未保存的更改。",
  "Failed to save configuration: %s": "保存配置失败：%s",
  "Failed to load OpenSplit data: %s": "加载 OpenSplit 数据失败：%s",

  // Status & Badges
  "Running": "运行中",
  "Stopped": "已停止",
  "Disabled": "已禁用",
  "Enabled": "启用",
  "PPE + NSS": "PPE + NSS",
  "NSS-ECM": "NSS-ECM",
  "Generic": "通用栈",
  "UP": "在线",
  "DEGRADED": "降级",
  "DOWN": "离线",
  "DISABLED": "已禁用",
  "UNKNOWN": "未知",
  "AUTO": "自动",
  "OK": "正常",
  "Healthy": "健康",
  "Warnings": "存在警告",
  "Action Required": "需要处理",
  "Active": "已激活",
  "Inactive": "未激活",
  "Supported": "已支持",
  "Unsupported": "不支持",
  "Never": "从未",
  "N/A": "不适用",
  "Normal": "正常",
  "Failover Active": "故障切换中",

  // Overview
  "OpenSplit Overview": "OpenSplit 概览",
  "Update Geo Now": "立即更新 Geo",
  "Reload Service": "重载服务",
  "Refresh NSS Audit": "刷新 NSS 体检",
  "View Logs": "查看日志",
  "OpenSplit Logs": "OpenSplit 运行日志",
  "All Logs": "全部日志",
  "Syslog": "系统日志",
  "Geo Update Log": "Geo 更新日志",
  "Filter logs...": "按关键词或级别筛选日志...",
  "Auto-refresh": "自动刷新",
  "Copy": "复制",
  "Copied to clipboard.": "已复制到剪贴板。",
  "No log entries found.": "暂无相关日志记录。",
  "%d lines": "%d 行",
  "Updating GeoIP/GeoSite lists in background...": "正在后台更新 GeoIP / GeoSite 规则库...",
  "Geo update completed": "Geo 规则库更新完成",
  "Geo update failed": "Geo 规则库更新失败",
  "Geo update triggered.": "已触发 Geo 数据库更新。",
  "Move up": "上移优先级",
  "Move down": "下移优先级",

  // Per-Device Policy & Hit Counters
  "Device Policies": "设备策略",
  "Per-Device Routing Policies": "按设备定向路由策略",
  "Devices listed here are evaluated before all split-routing rules. Route specific clients 100% direct through main WAN (full PPE/NSS offload) or force all their traffic via a chosen bypass gateway.":
    "此列表中的设备匹配优先级高于所有分流规则，可指定终端 100% 走主路由 WAN 直连（满速 PPE/NSS 硬件加速）或强制全流量经指定旁路网关转发。",
  "Configured Device Policies": "已配置的设备策略",
  "Policy": "路由策略",
  "Policy Action": "设备动作",
  "Add Direct": "添加直连",
  "Force Gateway": "强制走网关",
  "Added %s (%s) with gateway policy (%s). Click \"Save & Apply\" to activate.":
    "已将 %s (%s) 设为强制走旁路网关（%s），请点击“保存并应用”使其生效。",
  "Hits": "命中流量",
  "%s pkts": "%s 包",
  "No hits yet": "暂无命中",

  // RTT Trend & Failover Timeline
  "Avg %s": "均值 %s",
  "Min %s": "最低 %s",
  "Drop %d": "丢包 %d",
  "Failover & Recovery Timeline (%d)": "故障切换与恢复时间线（%d 条）",
  "No failover transitions recorded yet.": "暂未记录到网关故障切换事件。",
  "Effective": "生效目标",

  // Hardware Offload Flow Inspector
  "Inspect Flows": "硬件流诊断",
  "Hardware Offload Flow Inspector": "硬件卸载流诊断视图（PPE/NSS 实证）",
  "Total Flows": "活跃连接总数",
  "HW Offloaded": "硬件卸载流",
  "Direct WAN Offload": "直连 WAN 卸载率",
  "Gateway Flows": "旁路分流连接",
  "Filter by source IP...": "按源 IP 筛选（精确 IPv4 / IPv6）...",
  "All Targets": "全部去向",
  "Gateway Only": "仅旁路网关",
  "Unmarked": "未标记",
  "All Paths": "全部路径",
  "HW Offloaded Only": "仅硬件卸载 [OFFLOAD]",
  "Slow Path Only": "仅软件慢路径",
  "Source -> Destination": "源地址 → 目标地址",
  "Traffic": "流量",
  "Target": "分流去向",
  "Offload": "加速状态",
  "Slow Path": "软件路径",
  "No active conntrack flows match current filters.": "当前筛选条件下暂无活跃连接流。",

  // Remote Rule-Set Subscriptions
  "Supports built-in tags (cn, openai), remote URLs (https://...), or local files (file:/etc/opensplit/...).":
    "支持内置标签（如 cn、openai）、远程规则集订阅 URL（https://...）或本地文件（file:/etc/opensplit/...）。",
  "Remote URL": "远程订阅",
  "Local File": "本地文件",
  "Invalid source: use a tag name, http(s):// URL, url:https://..., or file:/path.":
    "规则源格式无效：请填写标签名、http(s):// 订阅链接、url:https://... 或 file:/路径。",

  // Config Tools, Wizard, Backup/Restore, Pre-Save Lint
  "Config Tools": "配置工具",
  "Configuration Tools & Wizards": "配置备份、场景向导与一致性预检",
  "Scenario Wizard": "场景一键向导",
  "Backup & Restore": "导入与导出",
  "Consistency Check": "保存前预检",
  "Apply Template": "套用此模板",
  "Template \"%s\" loaded into draft. Review and click \"Save & Apply\".":
    "已将模板“%s”载入草稿，核对网关地址后点击“保存并应用”即可生效。",
  "China Direct + Overseas Bypass": "大陆直连 + 海外旁路（经典模式）",
  "Default traffic routes through primary bypass gateway; Mainland China GeoIP & GeoSite route directly through main WAN for full PPE/NSS offload.":
    "默认流量走主旁路网关；中国大陆 GeoIP 与 GeoSite 直连主路由 WAN，享受满速 PPE/NSS 硬件加速。",
  "Direct Default + Selective Proxy": "全局直连 + 白名单定向代理",
  "All traffic defaults to Direct WAN; only overseas, AI, GitHub, Google, and Telegram traffic routes via bypass gateway.":
    "全局默认走主路由 WAN 直连，仅海外常用、AI、GitHub、Google、Telegram 等名单流量经旁路网关转发。",
  "Dual-Gateway Active/Backup HA": "双旁路主备自动容灾",
  "Primary gateway fails over to secondary backup gateway before falling back to Direct WAN, with independent IPv4/IPv6 health probing.":
    "主旁路网关故障时优先切换至备用旁路网关，双网关均不可用时自动回退至主路由 WAN 直连，支持 IPv4/IPv6 独立容灾。",
  "Export Configuration (JSON)": "导出配置快照（JSON）",
  "Download a portable JSON backup of all global settings, gateways, split rules, and device policies.":
    "导出包含全局设置、旁路网关、分流规则与设备策略的完整 JSON 配置备份，重刷固件后可一键还原。",
  "Download Backup": "下载备份文件",
  "Configuration exported.": "配置备份已导出。",
  "Import Configuration (JSON)": "导入配置快照（JSON）",
  "Upload a previously exported OpenSplit JSON file or paste JSON below. Imported settings are loaded into draft first so you can review before applying.":
    "上传之前导出的 OpenSplit JSON 文件或在下方粘贴内容；导入后先加载到编辑草稿，确认无误再点击“保存并应用”。",
  "Choose JSON File": "选择 JSON 文件",
  "Paste OpenSplit JSON here...": "在此粘贴 OpenSplit JSON 配置内容...",
  "Load into Draft": "导入到草稿",
  "Imported %d gateways, %d rules, %d devices into draft.":
    "已导入 %d 个网关、%d 条规则、%d 台设备策略到草稿，请点击“保存并应用”。",
  "No configuration issues detected.": "未检测到配置一致性隐患，可以安全保存并应用。",
  "%d errors, %d warnings": "%d 项错误，%d 项警告",
  "%d warnings": "%d 项提醒",
  "Inspect": "查看",
  "Default Policy references unknown gateway \"%s\".": "默认策略引用了不存在的网关“%s”。",
  "Default Policy targets disabled gateway \"%s\"; traffic will fall back to Direct WAN.":
    "默认策略指向了已禁用的网关“%s”，流量将自动回退至主路由 WAN 直连。",
  "OpenSplit is enabled, but no bypass gateways are currently enabled.":
    "OpenSplit 已开启，但当前没有任何启用的旁路网关。",
  "Single-arm gateway \"%s\" has no MAC address set; anti-loop protection relies on neighbor auto-resolution.":
    "单臂模式网关“%s”未填写 MAC 地址，防环路将依赖邻居表自动解析。",
  "LAN has active IPv6 PD prefixes, but gateway \"%s\" has no IPv6 Next-Hop configured (set \"auto\" to cover IPv6).":
    "检测到局域网存在活跃 IPv6 PD 前缀，但网关“%s”未配置 IPv6 下一跳（建议设为 \"auto\" 以覆盖双栈）。",
  "Rule \"%s\" references unknown gateway \"%s\".": "分流规则“%s”引用了不存在的网关“%s”。",
  "Rule \"%s\" targets disabled gateway \"%s\" and will be skipped.":
    "分流规则“%s”指向了已禁用的网关“%s”，运行时将被跳过。",
  "Device \"%s\" references unknown gateway \"%s\".": "设备策略“%s”引用了不存在的网关“%s”。",
  "Device \"%s\" targets disabled gateway \"%s\" and will be skipped.":
    "设备策略“%s”指向了已禁用的网关“%s”，运行时将被跳过。",
  "Failed to update Geo lists: %s": "更新 Geo 列表失败：%s",
  "OpenSplit reloaded.": "OpenSplit 已重新加载。",
  "Failed to reload OpenSplit: %s": "重载 OpenSplit 失败：%s",
  "Service & Runtime Status": "服务与运行状态",
  "Direct WAN Traffic": "直连 WAN 流量",
  "Gateway Split Traffic": "旁路分流流量",
  "Hardware Offloaded Flows": "硬件卸载流数量",
  "Default Policy": "默认策略",
  "%d packets": "%d 个包",
  "%s packets": "%s 个包",
  "%d rules / %d bypass devices": "%d 条规则 / %d 台直连设备",
  "Direct WAN vs Gateway traffic share": "直连 WAN 与旁路分流流量占比",
  "Direct WAN: %d%%": "直连 WAN：%d%%",
  "Gateway Split: %d%%": "旁路分流：%d%%",
  "LAN IPv6 PD Prefixes": "局域网 IPv6 PD 前缀",
  "None detected": "未检测到",
  "Last Updated": "最后更新",
  "PID: %d": "进程 PID：%d",
  "Active: %s": "当前生效：%s",
  "Wi-Fi NSS": "Wi-Fi NSS",

  // Overview Gateways
  "Gateway Health & Dual-Stack Failover": "旁路网关健康与双栈故障切换",
  "No gateways active or configured yet. Configure a gateway in the Gateways tab and enable OpenSplit.":
    "尚无活跃或已配置的旁路网关。请先在“旁路网关”页面完成配置并启用 OpenSplit。",
  "dedicated": "独立接口",
  "single-arm": "单臂模式",
  "Effective Target": "当前生效目标",
  "Table / Mark": "路由表 / 标记",
  "Last Switch": "最近切换",
  "Auto (waiting for neighbor)": "自动查找（等待邻居上线）",
  "Not configured": "未配置",
  "RTT: %s": "延迟：%s",
  "Fail: %d": "失败：%d",
  "Failovers: %d": "切换：%d",
  "Direct WAN (fallback cycle)": "主路由 WAN 直连（回退环路保护）",
  "Failover -> %s (%s)": "已切换 -> %s (%s)",
  "Failover -> Direct WAN": "已切换 -> 主路由 WAN 直连",

  // Overview NSS Doctor
  "Qualcomm NSS / Wi-Fi NSS Health Doctor": "高通 NSS / Wi-Fi NSS 硬件加速体检",
  "fw4 flow_offloading_hw": "fw4 硬件流卸载开关",
  "ath11k nss_offload / Wi-Fi NSS": "ath11k / Wi-Fi NSS 状态",
  "bridge-nf-call Guard": "bridge-nf-call 保护",
  "OK (0)": "正常（0）",
  "openwrt-ppe-nss requires fw4 flow_offloading=1 & flow_offloading_hw=1, bridge-nf-call=0, and no NAT66.":
    "openwrt-ppe-nss 架构要求开启 fw4 flow_offloading=1 与 flow_offloading_hw=1，保持 bridge-nf-call=0，且主路由禁止 NAT66。",
  "Classic qca-nss-ecm requires fw4 flow_offloading=0 & flow_offloading_hw=0 to avoid nf_flow_table conflicts.":
    "传统 qca-nss-ecm 架构要求关闭 fw4 flow_offloading=0 与 flow_offloading_hw=0，避免与 nf_flow_table 抢流冲突。",
  "Standard OpenWrt routing stack detected. OpenSplit never modifies fw4 flowtable or offload flags.":
    "检测到标准 OpenWrt 路由栈。OpenSplit 绝不修改 fw4 flowtable 或硬件卸载开关。",
  "No NSS audit details reported.": "暂无 NSS 自检详情。",
  "All diagnostic checks (%d)": "查看全部诊断检查项（%d 项）",
  "%d OK / %d Warn / %d Error": "%d 正常 / %d 警告 / %d 错误",

  // Overview Geo & DNS
  "GeoIP / GeoSite Database": "GeoIP / GeoSite 规则库",
  "Storage": "存储目录",
  "DNS Split": "DNS 分流",
  "DNS Off": "DNS 未分流",
  "Geo Set": "Geo 集合名称",
  "IPv4 CIDRs": "IPv4 网段数",
  "IPv6 CIDRs": "IPv6 网段数",
  "Domains": "域名数",
  "No GeoIP/GeoSite sets cached yet. Click \"Update Geo Now\" to download lists.":
    "尚未缓存 GeoIP/GeoSite 集合，请点击“立即更新 Geo”下载规则列表。",

  // Overview Route Tester
  "Interactive Route Tester": "在线分流模拟测试",
  "Destination IP or Domain": "目标 IP 或域名",
  "Protocol": "协议",
  "Port": "端口",
  "Test Route": "测试路由",
  "Optional source filters (Source IP / Source MAC)": "可选来源条件（源 IP / 源 MAC）",
  "Optional Source IP": "可选源 IP 地址",
  "Optional Source MAC": "可选源 MAC 地址",
  "Please enter a destination IPv4, IPv6, or domain name.":
    "请输入要测试的目标 IPv4、IPv6 地址或域名。",
  "Route test failed": "路由测试失败",
  "Route test error: %s": "路由测试出错：%s",
  "Gateway Anti-Loop": "旁路网关防环路放行",
  "Local / Reserved / LAN PD": "本地 / 保留网段 / LAN PD",
  "Per-Device Direct Bypass": "直连绕过设备",
  "Split-Routing Rule": "分流规则命中",
  "Direct WAN": "主路由 WAN 直连",
  "Matched Stage / Rule": "命中阶段 / 规则",
  "Configured Target": "配置目标",
  "fwmark / Routing Table": "fwmark / 路由表",
  "Kernel Route Path": "内核路由路径",
  "DNS Upstream": "DNS 上游分流",

  // General Settings
  "OpenSplit General Settings": "OpenSplit 常规设置",
  "Configure global routing behavior, DNS gateway split-routing, GeoIP/GeoSite sync, Qualcomm PPE/NSS mode, and fwmark isolation.":
    "配置全局分流行为、DNS 网关分流、GeoIP/GeoSite 同步策略、高通 PPE/NSS 模式及 fwmark 位掩码隔离。",
  "Basic": "基础设置",
  "DNS Split-Routing": "DNS 网关分流",
  "GeoIP / GeoSite": "GeoIP / GeoSite",
  "NSS & Failover": "NSS 与故障切换",
  "Advanced": "高级设置",
  "Enable OpenSplit": "启用 OpenSplit",
  "Master switch for OpenSplit split-routing. Ensure at least one gateway is configured before enabling.":
    "OpenSplit 分流引擎总开关。启用前请先确认已正确配置至少一个旁路网关。",
  "LAN Ingress Devices": "LAN 入站接口",
  "Only packets arriving on these LAN interfaces enter OpenSplit classification. WAN and dedicated bypass interfaces bypass classification with zero overhead.":
    "仅从这些局域网接口进入的流量会进入 OpenSplit 分类链；WAN 口与独立旁路接口零开销直通。",
  "WAN IPv4 Interfaces": "WAN IPv4 接口",
  "Primary IPv4 WAN UCI interface names monitored via hotplug for route recovery and diagnostics.":
    "主路由 IPv4 WAN 的 UCI 逻辑接口名，用于 hotplug 路由恢复与诊断。",
  "WAN IPv6 Interfaces": "WAN IPv6 接口",
  "Primary IPv6 WAN UCI interface names monitored via hotplug to dynamically refresh LAN IPv6 Prefix Delegation (PD) prefixes in @local_v6.":
    "主路由 IPv6 WAN 的 UCI 逻辑接口名，用于通过 hotplug 动态刷新 @local_v6 中的局域网 IPv6 PD 前缀。",
  "Fallback action when traffic matches neither a direct bypass device nor any split-routing rule.":
    "当流量未命中直连设备及任何分流规则时的兜底路由动作。",
  "Direct WAN (direct)": "主路由 WAN 直连（direct）",
  "Enable DNS Gateway Split-Routing": "启用 DNS 网关分流",
  "Route dnsmasq domain queries to direct WAN DNS or the matching bypass gateway DNS according to split-routing rules and default policy (with automatic failover).":
    "按分流规则优先级与默认策略通过 dnsmasq 将域名查询分流至直连 WAN DNS 或对应旁路网关 DNS（支持故障自动切换）。",
  "Direct WAN DNS Servers": "直连 WAN 上游 DNS",
  "Optional upstream DNS servers for direct-routed domains (e.g. 223.5.5.5, 119.29.29.29, or [2400:3200::1]#53). Leave empty to auto-detect WAN ISP DNS from resolv.conf.auto.":
    "可选：直连域名使用的上游 DNS（如 223.5.5.5、119.29.29.29 或 [2400:3200::1]#53）。留空则自动从 WAN resolv.conf.auto 获取运营商 DNS。",
  "Must be a valid IPv4 or IPv6 DNS server address with optional port (e.g. 223.5.5.5, 223.5.5.5#53, or [2400:3200::1]#53).":
    "必须是有效的 IPv4 或 IPv6 DNS 服务器地址，可选端口（例如 223.5.5.5、223.5.5.5#53 或 [2400:3200::1]#53）。",
  "Geo Storage Directory": "Geo 数据库存储目录",
  "Directory where downloaded GeoIP & GeoSite databases are persisted. Default /etc/opensplit/geo lives on /overlay flash so router reboots never require re-downloading; external mounts (e.g. /mnt/sda1/opensplit/geo) are also supported.":
    "已下载的 GeoIP / GeoSite 数据库持久化存储目录。默认位于 /etc/opensplit/geo（/overlay 闪存），重启路由器无需重新拉取；也支持填写外置存储挂载路径（如 /mnt/sda1/opensplit/geo）。",
  "Must be an absolute directory path without '..' or spaces (e.g. /etc/opensplit/geo).":
    "必须是绝对目录路径，且不能包含 '..' 或空格（例如 /etc/opensplit/geo）。",
  "/etc/opensplit/geo (Persistent)": "/etc/opensplit/geo（持久化闪存）",
  "/tmp/opensplit/geo (RAM)": "/tmp/opensplit/geo（内存 tmpfs）",
  "Geo Feed Mirror": "Geo 规则源镜像",
  "Upstream mirror used to fetch MetaCubeX GeoIP and GeoSite lists.":
    "用于下载 MetaCubeX GeoIP 和 GeoSite 列表的上游镜像源。",
  "jsDelivr CDN (Recommended)": "jsDelivr CDN（推荐）",
  "GitHub Raw": "GitHub 直连",
  "GH-Proxy Mirror": "GH-Proxy 加速镜像",
  "Custom Base URL": "自定义基础 URL",
  "Custom Geo Base URL": "自定义 Geo 基础 URL",
  "Base URL prefix expecting <base>/geoip/<tag>.list and <base>/geosite/<tag>.list.":
    "自定义基础 URL 前缀，需提供 <base>/geoip/<tag>.list 与 <base>/geosite/<tag>.list。",
  "Custom base URL is required when mirror is set to Custom.":
    "当镜像源设为“自定义基础 URL”时，此项为必填。",
  "Must be a valid http:// or https:// URL.": "必须是有效的 http:// 或 https:// 网址。",
  "Auto-Update Geo Lists": "定时自动更新 Geo 列表",
  "Automatically update GeoIP and GeoSite lists on schedule via cron.":
    "通过 cron 按计划自动更新 GeoIP 和 GeoSite 规则列表。",
  "Auto-Update Cron Schedule": "自动更新 Cron 表达式",
  "Standard 5-field cron expression (minute hour day month weekday). Default: 30 4 * * 1 (Monday 04:30).":
    "标准 5 字段 cron 表达式（分 时 日 月 周）。默认：30 4 * * 1（每周一 04:30）。",
  "Cron schedule cannot be empty.": "Cron 表达式不能为空。",
  "Cron schedule must contain exactly 5 space-separated fields.":
    "Cron 表达式必须包含 5 个以空格分隔的字段。",
  "GeoSite Dynamic Set Timeout": "GeoSite 动态集合超时",
  "nftables element timeout for IPs dynamically populated by dnsmasq-full nftset (e.g. 30m, 6h, 1d).":
    "dnsmasq-full nftset 动态写入 IP 的 nftables 集合元素过期时间（如 30m、6h、1d）。",
  "Must be a positive duration ending with s, m, h, or d (e.g. 6h).":
    "必须是以 s、m、h 或 d 结尾的正时长（例如 6h）。",
  "dnsmasq Config Directory": "dnsmasq 配置目录",
  "Set to \"auto\" to auto-detect OpenWrt 23.05/24.10 dnsmasq confdir, or specify an explicit directory path.":
    "设为 \"auto\" 自动识别 OpenWrt 23.05/24.10 dnsmasq 配置目录，或手动指定目录路径。",
  "Qualcomm Offload Stack Mode": "高通硬件加速栈模式",
  "Auto-detect distinguishes upstream PPE + NSS Wi-Fi (openwrt-ppe-nss, requires flow_offloading_hw=1) from classic NSS-ECM (qca-nss-ecm, requires flow_offloading=0). OpenSplit audits only and never mutates fw4 offload flags.":
    "自动检测可区分上游 PPE + NSS Wi-Fi（openwrt-ppe-nss，需开启 flow_offloading_hw=1）与传统 NSS-ECM（qca-nss-ecm，需关闭 flow_offloading=0）。OpenSplit 仅做检查告警，绝不擅自改写 fw4 卸载开关。",
  "Auto-detect (Recommended)": "自动检测（推荐）",
  "PPE + NSS (openwrt-ppe-nss)": "PPE + NSS（openwrt-ppe-nss 上游架构）",
  "Classic NSS-ECM (qca-nss-ecm)": "传统 NSS-ECM（qca-nss-ecm）",
  "Generic OpenWrt": "通用 OpenWrt",
  "Disable NSS Checks": "关闭 NSS 自检",
  "Flush Gateway Flows on Failover": "故障切换时精准清理旁路流",
  "Immediately tear down stale conntrack/hardware flows carrying the failed gateway fwmark so traffic recovers to WAN without waiting for idle timeout. Direct WAN and Wi-Fi NSS flows stay intact.":
    "网关故障时立即拆除携带该网关 fwmark 的陈旧 conntrack/硬件流，使连接无需等待空闲超时即可切回 WAN；直连 WAN 与 Wi-Fi NSS 加速流不受影响。",
  "Flush Existing Flows on Failback": "恢复时强制切回存量流",
  "Disabled by default (gentle failback): existing direct connections remain uninterrupted while new connections immediately use the recovered gateway.":
    "默认关闭（温和恢复）：正在进行的直连长连接不被打断，新建连接立即切回已恢复的旁路网关。",
  "fwmark Bitmask": "fwmark 位掩码",
  "32-bit hex bitmask reserved for OpenSplit (default 0x00ff0000, bits 16-23, zero conflict with mwan3 0x3f00 and SQM 0x00ff).":
    "OpenSplit 专用的 32 位十六进制位掩码（默认 0x00ff0000，第 16-23 位，与 mwan3 0x3f00 及 SQM 0x00ff 零冲突）。",
  "Must be a non-zero 32-bit hexadecimal mask such as 0x00ff0000.":
    "必须是非零的 32 位十六进制掩码（如 0x00ff0000）。",
  "Direct WAN Mark": "直连标记值",
  "Value within mark_mask stored in ct mark for explicitly classified direct-WAN connections (default 0x00fe0000).":
    "位于 mark_mask 内的值，用于记录已判定为直连 WAN 的连接 ct mark（默认 0x00fe0000）。",
  "Must be a non-zero 32-bit hexadecimal value such as 0x00fe0000.":
    "必须是非零的 32 位十六进制值（如 0x00fe0000）。",
  "Direct mark must fall completely inside mark_mask.":
    "直连标记值必须完全位于 mark_mask 掩码范围内。",
  "Log Level": "日志级别",
  "Syslog verbosity (logger -t opensplit).": "系统日志详细程度（logger -t opensplit）。",
  "Error": "错误（Error）",
  "Warning": "警告（Warning）",
  "Info": "信息（Info）",
  "Debug": "调试（Debug）",
  "Add entry and press Enter": "输入内容后按 Enter 添加",
  "Quick suggestions": "快捷选项",
  "At least one LAN ingress device is required.": "至少需要配置一个 LAN 入站接口。",

  // Gateways
  "Bypass Gateways": "旁路网关",
  "Define one or more bypass / side-router gateways with dual-stack IPv4/IPv6 routing and independent health probing.":
    "配置一个或多个旁路/旁路由网关，支持 IPv4/IPv6 双栈路由与独立健康探测。",
  "Configured Gateways": "已配置的旁路网关",
  "Add Gateway": "添加网关",
  "Edit Gateway: %s": "编辑网关：%s",
  "Gateway ID": "网关 ID",
  "Unique UCI section identifier (e.g. gw_main).": "唯一的 UCI 配置段名称（例如 gw_main）。",
  "Gateway ID already exists.": "该网关 ID 已存在。",
  "Gateway ID must start with a lowercase letter and contain 1-24 lowercase letters, digits, or underscores (e.g. gw_main).":
    "网关 ID 必须以小写字母开头，且仅包含 1-24 个小写字母、数字或下划线（例如 gw_main）。",
  "Gateway ID cannot be reserved name \"direct\" or \"main\".":
    "网关 ID 不能使用保留名称 \"direct\" 或 \"main\"。",
  "Network & Topology": "网络与拓扑",
  "Routing & Failover": "路由与故障切换",
  "Health Probe": "健康探测",
  "Display Name": "显示名称",
  "IPv4 Next-Hop": "IPv4 下一跳",
  "IPv6 Next-Hop": "IPv6 下一跳",
  "Auto (from IPv4)": "自动（根据 IPv4 查找）",
  "Auto-discover from IPv4 (auto)": "根据 IPv4 自动查找（auto）",
  "Lookup IPv6 from IPv4": "根据 IPv4 查找 IPv6",
  "Please enter a valid IPv4 Next-Hop address first.":
    "请先填写有效的 IPv4 下一跳地址。",
  "Resolved IPv6 %s (%s) from %s.": "已自动查找到 IPv6 地址 %s（%s），来源 IPv4：%s。",
  "Other candidates: %s": "其他候选地址：%s",
  "Could not find an IPv6 neighbor for %s. Ensure the gateway is reachable and has IPv6 enabled, or set IPv6 Next-Hop to \"auto\" to retry automatically.":
    "未找到 %s 对应的 IPv6 邻居记录。请确认旁路网关可达且已启用 IPv6，或将 IPv6 下一跳设为 \"auto\" 以在上线后自动重试。",
  "IPv6 lookup failed: %s": "IPv6 自动查找失败：%s",
  "IPv4 Next-Hop or Gateway MAC Address is required when IPv6 Next-Hop is set to \"auto\".":
    "当 IPv6 下一跳设为 \"auto\" 时，必须填写 IPv4 下一跳或网关 MAC 地址。",
  "Must be a valid IPv4 address.": "必须是有效的 IPv4 地址。",
  "Must be a valid IPv6 address, \"auto\", or empty to disable IPv6.":
    "必须是有效的 IPv6 地址、\"auto\"，或留空以禁用 IPv6。",
  "Egress Interface": "出接口",
  "Egress Interface is mandatory when IPv6 Next-Hop is a link-local (fe80::) address.":
    "当 IPv6 下一跳为链路本地地址（fe80::）时，出接口为必填项。",
  "Gateway MAC Address": "网关 MAC 地址",
  "Must be a valid MAC address (e.g. aa:bb:cc:dd:ee:ff).":
    "必须是有效的 MAC 地址（例如 aa:bb:cc:dd:ee:ff）。",
  "Topology Mode": "拓扑模式",
  "Auto-detect": "自动检测",
  "Dedicated Port / VLAN (Recommended)": "独立网口 / VLAN（推荐）",
  "Single-Arm on LAN (Requires Gateway SNAT)": "同网段单臂模式（需旁路网关开启 SNAT）",
  "Single-arm warning: enable SNAT/MASQUERADE on the bypass gateway to prevent asymmetric triangle routing and preserve PPE/NSS offload.":
    "单臂提示：请在旁路网关侧开启 SNAT/MASQUERADE（或由本地代理终结回源），以杜绝三角路由并保护 PPE/NSS 硬件卸载。",
  "Gateway DNS Server": "网关 DNS 服务器",
  "Optional DNS upstream for domains routed via this gateway. Empty or \"auto\" queries gateway IP:53. Supports custom port (10.10.10.2#1053) or external DNS (8.8.8.8#53).":
    "可选：经此网关分流的域名使用的 DNS 上游。留空或 \"auto\" 默认本网关 53 端口，支持自定义端口（10.10.10.2#1053）或经网关转发的外部 DNS（8.8.8.8#53）。",
  "Must be empty, \"auto\", or a valid IPv4/IPv6 DNS server with optional port (e.g. 10.10.10.2#1053 or 8.8.8.8#53).":
    "必须留空、填 \"auto\"，或为有效的 IPv4/IPv6 DNS 地址（如 10.10.10.2#1053 或 8.8.8.8#53）。",
  "Priority": "优先级",
  "Routing Table ID": "路由表编号",
  "Auto (201..250)": "自动（201..250）",
  "Routing Table ID must be a positive integer.": "路由表编号必须为正整数。",
  "Linux reserved tables (0, 253, 254, 255) are forbidden.":
    "禁止使用 Linux 保留路由表编号（0、253、254、255）。",
  "Routing Table ID must be within 200..250 or 300..999.":
    "路由表编号必须在 200..250 或 300..999 范围内。",
  "fwmark": "fwmark 标记",
  "Auto (0x00010000..)": "自动（0x00010000..）",
  "fwmark must be a non-zero 32-bit hex value (e.g. 0x00010000).":
    "fwmark 必须为非零的 32 位十六进制值（例如 0x00010000）。",
  "fwmark must fall inside configured mark_mask (%s).":
    "fwmark 必须完全位于已配置的 mark_mask（%s）范围内。",
  "fwmark cannot equal direct_mark (%s).": "fwmark 不能与 direct_mark（%s）相同。",
  "Fallback on Failover": "故障切换回退目标",
  "Independent IPv4 / IPv6 Failover": "IPv4 / IPv6 独立故障切换",
  "When enabled, IPv4 and IPv6 fail over and recover independently. When disabled, failure of either stack fails over both together.":
    "启用后，IPv4 与 IPv6 独立进行故障切换和恢复；禁用后，任一协议栈故障将同时切换双栈。",
  "Probe Method": "探测方式",
  "TCP Connect": "TCP 连接探测",
  "ICMP Ping": "ICMP Ping 探测",
  "DNS Query": "DNS 查询探测",
  "HTTP 204 Check": "HTTP 204 探测",
  "Disabled (Always UP)": "禁用探测（始终视为在线）",
  "IPv4 Probe Target": "IPv4 探测目标",
  "IPv6 Probe Target": "IPv6 探测目标",
  "Probe Interval (s)": "探测间隔（秒）",
  "Probe Timeout (s)": "探测超时（秒）",
  "Timeout must be at least 1 second.": "超时时间至少为 1 秒。",
  "Probe Timeout cannot be greater than Probe Interval.":
    "探测超时时间不能大于探测间隔。",
  "Probe Interval must be at least 2 seconds.": "探测间隔至少为 2 秒。",
  "Failure Threshold": "判定故障次数",
  "Recovery Threshold": "判定恢复次数",
  "Threshold must be at least 1.": "阈值必须至少为 1。",
  "Actions": "操作",
  "No gateways configured yet.": "尚未配置任何旁路网关。",
  "Delete gateway \"%s\"?": "确定删除旁路网关“%s”吗？",

  // Split Rules
  "Split-Routing Rules": "分流规则",
  "Evaluated in ascending priority order after Per-Device Direct Bypass. Unmatched traffic falls through to Default Policy.":
    "在直连绕过设备之后按优先级从小到大依次匹配；未命中任何规则的流量将走默认策略。",
  "Routing Rules": "分流规则列表",
  "Add Rule": "添加规则",
  "Edit Rule": "编辑规则",
  "Edit Rule: %s": "编辑规则：%s",
  "Rule Name": "规则名称",
  "Action": "分流动作",
  "Route via Gateway": "转发至旁路网关",
  "Gateway (Unassigned)": "旁路网关（未指定）",
  "Gateway: %s": "网关：%s",
  "Target Gateway": "目标旁路网关",
  "Target Gateway is required when Action is \"Route via Gateway\".":
    "当分流动作为“转发至旁路网关”时，必须选择目标旁路网关。",
  "All": "全部",
  "Destination Match": "目标匹配",
  "Source Match": "来源匹配",
  "Destination Summary": "目标匹配摘要",
  "Source Summary": "来源匹配摘要",
  "Any Destination": "任意目标",
  "Any Source": "任意来源",
  "Domain": "域名",
  "GeoIP Tags / Sources": "GeoIP 标签 / 规则源",
  "GeoSite Tags / Sources": "GeoSite 标签 / 规则源",
  "Custom Domains": "自定义域名",
  "Destination IPv4 / CIDR": "目标 IPv4 / CIDR",
  "Destination IPv6 / CIDR": "目标 IPv6 / CIDR",
  "Destination Ports": "目标端口",
  "Source MAC Addresses": "源 MAC 地址",
  "Source IPv4 / CIDR": "源 IPv4 / CIDR",
  "Source IPv6 / CIDR": "源 IPv6 / CIDR",
  "Invalid empty port entry.": "端口项不能为空。",
  "Port range must be within 1-65535 with start <= end.":
    "端口范围须在 1-65535 之间且起始端口不大于结束端口。",
  "Port number must be between 1 and 65535.": "端口号必须在 1 到 65535 之间。",
  "Invalid port expression. Use single ports (443), comma lists (80,443), or ranges (8000-8999).":
    "端口格式无效。请使用单个端口（443）、逗号列表（80,443）或范围（8000-8999）。",
  "Must be a valid IPv4 address or CIDR (e.g. 1.1.1.0/24).":
    "必须是有效的 IPv4 地址或 CIDR 网段（例如 1.1.1.0/24）。",
  "Must be a valid IPv6 address or CIDR (e.g. 2606:4700::/32).":
    "必须是有效的 IPv6 地址或 CIDR 网段（例如 2606:4700::/32）。",
  "Filter rules...": "筛选规则名称、GeoIP、GeoSite、域名或网段...",
  "Default fallback after all rules": "所有规则未命中时的兜底策略",
  "No split-routing rules configured.": "暂无分流规则。",
  "Delete rule \"%s\"?": "确定删除规则“%s”吗？",

  // Direct Devices
  "Direct Bypass Devices": "直连绕过设备",
  "Devices listed here always route directly through the main WAN (100% PPE/NSS hardware offload) and are evaluated before all split-routing rules.":
    "此列表中的设备始终走主路由 WAN 直连（享受 100% PPE/NSS 硬件加速），且匹配优先级高于所有分流规则。",
  "Configured Direct-Bypass Devices": "已配置的直连设备",
  "Add Device": "添加设备",
  "Edit Direct Device": "编辑直连设备",
  "Edit Direct Device: %s": "编辑直连设备：%s",
  "Device Name": "设备名称",
  "MAC Address (Recommended)": "MAC 地址（推荐）",
  "MAC Address": "MAC 地址",
  "Static IPv4 / CIDR": "静态 IPv4 / CIDR",
  "Static IPv6 / CIDR": "静态 IPv6 / CIDR",
  "IPv6 Interface-ID Suffix": "IPv6 接口标识符后缀",
  "Comment": "备注",
  "Optional notes": "可选备注信息",
  "Specify at least one identifier: MAC Address, IPv4, IPv6, or IPv6 Suffix.":
    "请至少填写 MAC 地址、IPv4、IPv6 或 IPv6 后缀中的一项。",
  "IPv6 suffix must start with \"::\" followed by 1 to 4 hexadecimal groups (e.g. ::1234:5678:9abc:def0 or ::100).":
    "IPv6 后缀必须以 \"::\" 开头，后跟 1 至 4 组十六进制数（例如 ::1234:5678:9abc:def0 或 ::100）。",
  "Invalid IPv6 suffix syntax.": "无效的 IPv6 后缀格式。",
  "IPv6 Interface-ID suffix must have between 1 and 4 16-bit hex groups (lower 64 bits).":
    "IPv6 接口标识符后缀必须包含 1 至 4 组 16 位十六进制数（低 64 位）。",
  "Each group in IPv6 suffix must be 1 to 4 hex digits.":
    "IPv6 后缀中的每组必须是 1 至 4 位十六进制字符。",
  "Why MAC Address Bypass is Recommended for Dual-Stack IPv6":
    "为什么 IPv6 双栈环境强烈推荐按 MAC 地址直连",
  "Modern devices rotate temporary IPv6 privacy addresses (RFC 8981) and ISPs periodically change IPv6 PD prefixes. Matching by MAC address (ether saddr) reliably bypasses both IPv4 and all IPv6 addresses of a LAN client at once. For devices behind a downstream L3 router, use Static IPv4/IPv6 or an IPv6 Interface-ID Suffix.":
    "现代终端会定期轮换 IPv6 隐私临时地址（RFC 8981），且运营商也会变动 IPv6 PD 前缀。按 MAC 地址（ether saddr）匹配可一次性稳定覆盖该局域网设备的 IPv4 与所有 IPv6 地址。若设备位于下游三层路由器后，请改用静态 IPv4/IPv6 或 IPv6 接口标识符后缀。",
  "Discovered LAN Devices (Quick-Add)": "已发现的局域网设备（一键添加）",
  "Filter by hostname, MAC, or IP...": "按主机名、MAC 或 IP 筛选...",
  "Refresh LAN Neighbors": "刷新局域网设备",
  "Failed to refresh LAN neighbors: %s": "刷新局域网邻居列表失败：%s",
  "%d devices": "%d 台设备",
  "Hostname": "主机名",
  "IPv4 Addresses": "IPv4 地址",
  "IPv6 Addresses": "IPv6 地址",
  "Interface": "接口",
  "State": "状态",
  "Quick Action": "快捷操作",
  "Unnamed": "未命名",
  "Already Added": "已添加",
  "Add Direct Bypass": "添加直连",
  "Added via LAN Neighbor Quick-Add": "通过局域网设备快捷添加",
  "Added %s (%s) as a direct-bypass device. Click \"Save & Apply\" to activate.":
    "已将 %s (%s) 添加为直连设备，请点击“保存并应用”使其生效。",
  "No discovered devices match \"%s\".": "未找到匹配 \"%s\" 的局域网设备。",
  "No active LAN neighbors discovered from neighbor table or DHCP leases.":
    "未在邻居表或 DHCP 租约中发现活跃的局域网设备。",
  "No direct-bypass devices configured yet.": "尚未配置任何直连绕过设备。",
  "Delete device \"%s\"?": "确定删除直连设备“%s”吗？",
};
