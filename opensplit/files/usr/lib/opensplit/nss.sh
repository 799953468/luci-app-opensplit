#!/bin/sh
# OpenSplit Qualcomm PPE+NSS & NSS-ECM compatibility, diagnostics, sysctl guard,
# and safe failover flow teardown (POSIX sh / BusyBox ash compatible).
#
# Normative invariants (docs/NSS_GUIDE.md & docs/ARCHITECTURE.md §7):
# - Dual Qualcomm offload stack awareness: `ppe-nss` vs `nss-ecm` vs `generic`.
# - NEVER edit `table inet fw4`, NEVER flip `firewall.@defaults[0].flow_offloading*`.
# - NEVER set `net.bridge.bridge-nf-call-iptables/ip6tables=1`.
# - NEVER stop/rmmod/restart `ath11k`, `nss-wifi`, `ecm`, `qca_nss_drv`.
# - NEVER run `nft flush ruleset` or `nft flush flowtable`.

if [ "${_OPENSPLIT_NSS_LOADED:-0}" = "1" ] && [ "${OPENSPLIT_RELOAD_NSS:-0}" != "1" ]; then
	return 0 2>/dev/null || exit 0
fi
_OPENSPLIT_NSS_LOADED=1

. "${OPENSPLIT_LIB_DIR:-/usr/lib/opensplit}/common.sh"

# ------------------------------------------------------------------------------
# 1. Dual Qualcomm Offload Stack Detection (ARCHITECTURE.md §7.1)
# ------------------------------------------------------------------------------

nss_detect_stack() {
	_cfg_mode="${1:-}"
	if [ -z "$_cfg_mode" ]; then
		_cfg_mode="$(uci_get_option opensplit main nss_mode auto)"
	fi

	case "$_cfg_mode" in
		ppe-nss|nss-ecm|generic|off)
			printf '%s\n' "$_cfg_mode"
			return 0
			;;
	esac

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
	return 0
}

# ------------------------------------------------------------------------------
# Internal Sysctl & Proc Read Helpers (SYS_ROOT-aware for local tests)
# ------------------------------------------------------------------------------

_read_sysctl() {
	_key="$1"
	_proc_path="${SYS_ROOT}/proc/sys/$(printf '%s' "$_key" | tr '.' '/')"
	if [ -r "$_proc_path" ]; then
		cat "$_proc_path" 2>/dev/null | head -n 1 | tr -d ' \t\r'
		return 0
	fi
	if [ -z "$SYS_ROOT" ] && command -v sysctl >/dev/null 2>&1; then
		sysctl -n "$_key" 2>/dev/null | head -n 1 | tr -d ' \t\r'
		return 0
	fi
	return 1
}

_read_uptime_sec() {
	if [ -r "${SYS_ROOT}/proc/uptime" ]; then
		awk '{printf "%d\n", $1}' "${SYS_ROOT}/proc/uptime" 2>/dev/null || echo 999
	else
		echo 999
	fi
}

_is_kernel_bool_true() {
	case "${1:-}" in
		1|Y|y|true|TRUE) return 0 ;;
		*) return 1 ;;
	esac
}

nss_get_hw_offload_flows() {
	_stack="$1"
	_cnt=0
	case "$_stack" in
		ppe-nss)
			if [ -r "${SYS_ROOT}/proc/net/nf_conntrack" ]; then
				_cnt="$(grep -c 'HW_OFFLOAD' "${SYS_ROOT}/proc/net/nf_conntrack" 2>/dev/null || true)"
				is_valid_uint "$_cnt" || _cnt=0
			fi
			;;
		nss-ecm)
			if [ -r "${SYS_ROOT}/sys/kernel/debug/ecm/ecm_db/connection_count" ]; then
				_cnt="$(cat "${SYS_ROOT}/sys/kernel/debug/ecm/ecm_db/connection_count" 2>/dev/null | tr -dc '0-9' || true)"
				is_valid_uint "$_cnt" || _cnt=0
			fi
			;;
		*)
			if [ -r "${SYS_ROOT}/proc/net/nf_conntrack" ]; then
				_cnt="$(grep -c 'OFFLOAD' "${SYS_ROOT}/proc/net/nf_conntrack" 2>/dev/null || true)"
				is_valid_uint "$_cnt" || _cnt=0
			fi
			;;
	esac
	echo "$_cnt"
}

nss_is_wifi_nss_active() {
	_stack="$1"
	case "$_stack" in
		ppe-nss)
			_ath_param=""
			if [ -r "${SYS_ROOT}/sys/module/ath11k/parameters/nss_offload" ]; then
				_ath_param="$(cat "${SYS_ROOT}/sys/module/ath11k/parameters/nss_offload" 2>/dev/null | tr -d ' \t\r\n')"
			fi
			_boot_ok=0
			for _bf in "${SYS_ROOT}/sys/kernel/debug"/*.nss/boot; do
				if [ -r "$_bf" ]; then
					_bv="$(cat "$_bf" 2>/dev/null | tr -d ' \t\r\n')"
					if [ "$_bv" = "1" ]; then
						_boot_ok=1
					fi
				fi
			done
			_pending_stale=0
			if [ -e "${SYS_ROOT}/etc/nss-wifi.pending" ]; then
				_up="$(_read_uptime_sec)"
				if [ "$_up" -gt 120 ]; then
					_pending_stale=1
				fi
			fi
			if _is_kernel_bool_true "$_ath_param" && [ "$_boot_ok" = "1" ] && [ "$_pending_stale" = "0" ]; then
				echo 1
				return 0
			fi
			# Also consider active if nss_offload is true (1/Y) and nss_wifi_drv loaded without debugfs boot file
			if _is_kernel_bool_true "$_ath_param" && [ -d "${SYS_ROOT}/sys/module/nss_wifi_drv" ] && [ "$_pending_stale" = "0" ]; then
				_has_boot_file=0
				for _bf in "${SYS_ROOT}/sys/kernel/debug"/*.nss/boot; do
					[ -e "$_bf" ] && _has_boot_file=1
				done
				if [ "$_has_boot_file" = "0" ]; then
					echo 1
					return 0
				fi
			fi
			echo 0
			;;
		nss-ecm)
			_ath_param=""
			if [ -r "${SYS_ROOT}/sys/module/ath11k/parameters/nss_offload" ]; then
				_ath_param="$(cat "${SYS_ROOT}/sys/module/ath11k/parameters/nss_offload" 2>/dev/null | tr -d ' \t\r\n')"
			fi
			if _is_kernel_bool_true "$_ath_param" || [ -e "${SYS_ROOT}/sys/kernel/debug/qca-nss-drv/stats/wifi" ]; then
				echo 1
			else
				echo 0
			fi
			;;
		*)
			echo 0
			;;
	esac
}

# ------------------------------------------------------------------------------
# 2. Single-Arm Topology Sysctl Management (ARCHITECTURE.md §7.3, NSS_GUIDE §4.2)
# ------------------------------------------------------------------------------

# Return unique single-arm Linux device names for enabled gateways, one per line.
_nss_collect_single_arm_devs() {
	_lan_devs=""
	for _lif in $(uci_get_list opensplit main lan_ifaces); do
		_ldev="$(resolve_iface_dev "$_lif")"
		[ -n "$_ldev" ] && _lan_devs="${_lan_devs} ${_ldev} "
	done
	if [ -z "$_lan_devs" ]; then
		_lan_devs=" br-lan "
	fi

	_seen=" "
	for _gw in $(uci_list_sections opensplit gateway); do
		_en="$(uci_get_bool opensplit "$_gw" enabled 1)"
		[ "$_en" = "1" ] || continue
		_iface="$(uci_get_option opensplit "$_gw" iface "")"
		[ -n "$_iface" ] || continue
		_dev="$(resolve_iface_dev "$_iface")"
		_topo="$(uci_get_option opensplit "$_gw" topology auto)"

		if [ "$_topo" = "auto" ]; then
			case "$_lan_devs" in
				*" ${_dev} "*) _topo="single-arm" ;;
				*) _topo="dedicated" ;;
			esac
		fi

		if [ "$_topo" = "single-arm" ]; then
			case "$_seen" in
				*" ${_dev} "*) ;;
				*)
					_seen="${_seen}${_dev} "
					printf '%s\n' "$_dev"
					;;
			esac
		fi
	done
}

# Apply single-arm sysctls and persist /etc/sysctl.d/90-opensplit.conf ONLY
# when single-arm interfaces are present. Never touch bridge-nf-call or fw4!
nss_apply_single_arm_sysctls() {
	_devs="$*"
	_sysctl_file="${SYS_ROOT}/etc/sysctl.d/90-opensplit.conf"

	if [ -z "$_devs" ]; then
		nss_cleanup_single_arm_sysctls
		return 0
	fi

	_buf="# Auto-generated by OpenSplit for single-arm bypass gateway topology
# NOTE: OpenSplit NEVER sets net.bridge.bridge-nf-call-* or modifies fw4 offload.
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.all.src_valid_mark = 1
net.netfilter.nf_conntrack_tcp_be_liberal = 1
"
	for _dev in $_devs; do
		if ! is_valid_iface "$_dev"; then
			log_warn "Skipping invalid single-arm device name for sysctl: $_dev"
			continue
		fi
		_buf="${_buf}net.ipv4.conf.${_dev}.send_redirects = 0
net.ipv4.conf.${_dev}.accept_redirects = 0
net.ipv6.conf.${_dev}.accept_redirects = 0
net.ipv4.conf.${_dev}.rp_filter = 2
net.ipv4.conf.${_dev}.src_valid_mark = 1
"
	done

	if [ "$OPENSPLIT_DRY_RUN" = "1" ]; then
		log_info "[dry-run] Would write $_sysctl_file for single-arm devs: $_devs"
		return 0
	fi

	atomic_write_file "$_sysctl_file" "$_buf"
	log_info "Wrote single-arm sysctl config: $_sysctl_file (devs: $_devs)"

	# Apply live via sysctl when running against real root
	if [ -z "$SYS_ROOT" ] && command -v sysctl >/dev/null 2>&1; then
		sysctl -p "$_sysctl_file" >/dev/null 2>&1 || {
			# Apply line-by-line so one missing ipv6 key doesn't abort others
			printf '%s\n' "$_buf" | while IFS= read -r _line; do
				case "$_line" in
					""|\#*) continue ;;
				esac
				_kv="$(printf '%s' "$_line" | sed 's/ *= */=/')"
				sysctl -w "$_kv" >/dev/null 2>&1 || true
			done
		}
	fi
	return 0
}

nss_cleanup_single_arm_sysctls() {
	_sysctl_file="${SYS_ROOT}/etc/sysctl.d/90-opensplit.conf"
	if [ "$OPENSPLIT_DRY_RUN" = "1" ]; then
		return 0
	fi
	if [ -f "$_sysctl_file" ]; then
		rm -f "$_sysctl_file" 2>/dev/null || true
		log_info "Removed single-arm sysctl config: $_sysctl_file"
	fi
	return 0
}

# ------------------------------------------------------------------------------
# 3. Safe Failover Flow Teardown (ARCHITECTURE.md §7.3, NSS_GUIDE §6.1)
# ------------------------------------------------------------------------------

# Usage: nss_defunct_gateway <v4|v6> <gw_mark> <mark_mask>
nss_defunct_gateway() {
	_family="$1"
	_gw_mark="$2"
	_mark_mask="${3:-0x00ff0000}"
	_stack="$(nss_detect_stack)"

	_ct_fam="ipv4"
	case "$_family" in
		v4|ipv4|4) _ct_fam="ipv4" ;;
		v6|ipv6|6) _ct_fam="ipv6" ;;
		*)
			log_error "nss_defunct_gateway: invalid family '$_family'"
			return 1
			;;
	esac

	if [ "$OPENSPLIT_DRY_RUN" = "1" ]; then
		log_info "[dry-run] Would flush ${_ct_fam} conntrack mark ${_gw_mark}/${_mark_mask} (stack=${_stack})"
		return 0
	fi

	# Primary path for ALL stacks (ppe-nss, nss-ecm, generic):
	# Targeted conntrack deletion by gateway fwmark preserves 100% of direct/NSS flows.
	if command -v conntrack >/dev/null 2>&1; then
		log_info "Flushing ${_ct_fam} conntrack entries with mark ${_gw_mark}/${_mark_mask}"
		conntrack -f "$_ct_fam" -D --mark "${_gw_mark}/${_mark_mask}" >/dev/null 2>&1 || true
		return 0
	fi

	# Fallback ONLY when conntrack CLI is absent:
	case "$_stack" in
		nss-ecm)
			_defunct_path="${SYS_ROOT}/sys/kernel/debug/ecm/ecm_db/defunct_all"
			if [ -w "$_defunct_path" ]; then
				log_warn "conntrack CLI not installed; falling back to NSS-ECM defunct_all"
				printf '1\n' > "$_defunct_path" 2>/dev/null || true
			else
				log_warn "conntrack CLI not installed and ${_defunct_path} unavailable; stale ECM flows will age out naturally"
			fi
			;;
		ppe-nss)
			# NEVER attempt `nft flush flowtable` (invalid) or restart ath11k/nss-wifi!
			log_warn "conntrack CLI not installed on ppe-nss; install 'conntrack' for instant failover teardown (flows will idle-timeout in ~30s)"
			;;
		*)
			log_warn "conntrack CLI not installed; stale failover flows will time out naturally"
			;;
	esac
	return 0
}

# Flush stale proxy-marked conntrack flows (and PPE/NSS offloaded entries) for
# all enabled bypass_device entries so newly added bypass devices immediately
# stop routing existing long-lived connections through bypass gateways.
# Preserves all direct flows and all other LAN devices' connections.
nss_defunct_bypass_devices() {
	_mark_mask="${1:-${OPENSPLIT_MARK_MASK:-0x00ff0000}}"
	_gw_marks=""

	for _gw in ${GW_ENABLED_IDS:-}; do
		_m="$(gw_var "$_gw" FWMARK 2>/dev/null || true)"
		if [ -n "$_m" ]; then
			_gw_marks="${_gw_marks} ${_m}"
		fi
	done
	if [ -z "$_gw_marks" ]; then
		return 0
	fi

	if ! command -v conntrack >/dev/null 2>&1; then
		return 0
	fi

	_bd_v4=""
	_bd_v6=""
	_bd_macs=""
	for _bd in $(uci_list_sections opensplit bypass_device); do
		_en="$(uci_get_bool opensplit "$_bd" enabled 1)"
		[ "$_en" = "1" ] || continue

		_mac="$(uci_get_option opensplit "$_bd" mac "")"
		if [ -n "$_mac" ] && is_valid_mac "$_mac"; then
			_bd_macs="${_bd_macs} $(normalize_mac "$_mac")"
		fi

		_ip4="$(uci_get_option opensplit "$_bd" ipv4 "")"
		if [ -n "$_ip4" ] && is_valid_ipv4_cidr "$_ip4"; then
			case "$_ip4" in
				*/32) _bd_v4="${_bd_v4} ${_ip4%/32}" ;;
				*/*) ;;
				*) _bd_v4="${_bd_v4} ${_ip4}" ;;
			esac
		fi

		_ip6="$(uci_get_option opensplit "$_bd" ipv6 "")"
		if [ -n "$_ip6" ] && is_valid_ipv6_cidr "$_ip6"; then
			case "$_ip6" in
				*/128) _bd_v6="${_bd_v6} ${_ip6%/128}" ;;
				*/*) ;;
				*) _bd_v6="${_bd_v6} ${_ip6}" ;;
			esac
		fi
	done

	# Resolve MAC-configured bypass devices to active LAN IPv4/IPv6 neighbors
	if [ -n "$_bd_macs" ] && command -v ip >/dev/null 2>&1; then
		_n4_ips="$(ip -4 neigh show 2>/dev/null | awk -v macs="$_bd_macs" '
			BEGIN {
				n = split(macs, arr, " ")
				for (i = 1; i <= n; i++) {
					if (arr[i] != "") want[tolower(arr[i])] = 1
				}
			}
			{
				for (i = 1; i <= NF; i++) {
					if ($i == "lladdr" && (i + 1) <= NF) {
						if (tolower($(i + 1)) in want) {
							print $1
						}
						break
					}
				}
			}' || true)"
		for _x in $_n4_ips; do
			is_valid_ipv4 "$_x" && _bd_v4="${_bd_v4} ${_x}"
		done

		_n6_ips="$(ip -6 neigh show 2>/dev/null | awk -v macs="$_bd_macs" '
			BEGIN {
				n = split(macs, arr, " ")
				for (i = 1; i <= n; i++) {
					if (arr[i] != "") want[tolower(arr[i])] = 1
				}
			}
			{
				if ($1 ~ /^[Ff][Ee]80:/) next
				for (i = 1; i <= NF; i++) {
					if ($i == "lladdr" && (i + 1) <= NF) {
						if (tolower($(i + 1)) in want) {
							print $1
						}
						break
					}
				}
			}' || true)"
		for _x in $_n6_ips; do
			is_valid_ipv6 "$_x" && _bd_v6="${_bd_v6} ${_x}"
		done
	fi

	# Deduplicate collected targets
	_bd_v4="$(printf '%s\n' $_bd_v4 | sort -u)"
	_bd_v6="$(printf '%s\n' $_bd_v6 | sort -u)"

	if [ -z "$_bd_v4" ] && [ -z "$_bd_v6" ]; then
		return 0
	fi

	if [ "$OPENSPLIT_DRY_RUN" = "1" ]; then
		log_info "[dry-run] Would flush stale proxy conntrack entries for bypass devices"
		return 0
	fi

	for _m in $_gw_marks; do
		for _x in $_bd_v4; do
			[ -n "$_x" ] || continue
			conntrack -f ipv4 -D -s "$_x" --mark "${_m}/${_mark_mask}" >/dev/null 2>&1 || true
		done
		for _x in $_bd_v6; do
			[ -n "$_x" ] || continue
			conntrack -f ipv6 -D -s "$_x" --mark "${_m}/${_mark_mask}" >/dev/null 2>&1 || true
		done
	done
	return 0
}
# ------------------------------------------------------------------------------

# Accumulator helpers for check-nss
_nss_add_check() {
	_cid="$1"
	_clvl="$2"
	_cmsg="$3"
	_crem="$4"

	case "$_clvl" in
		ok)    _NSS_CNT_OK=$((_NSS_CNT_OK + 1)) ;;
		info)  _NSS_CNT_INFO=$((_NSS_CNT_INFO + 1)) ;;
		warn)  _NSS_CNT_WARN=$((_NSS_CNT_WARN + 1)) ;;
		error) _NSS_CNT_ERROR=$((_NSS_CNT_ERROR + 1)) ;;
	esac

	_entry="$(printf '{"id":%s,"level":%s,"message":%s,"remediation":%s}' \
		"$(json_str "$_cid")" \
		"$(json_str "$_clvl")" \
		"$(json_str "$_cmsg")" \
		"$(json_str "$_crem")")"

	if [ -n "$_NSS_CHECKS_JSON" ]; then
		_NSS_CHECKS_JSON="${_NSS_CHECKS_JSON},${_entry}"
	else
		_NSS_CHECKS_JSON="${_entry}"
	fi

	if [ "$_clvl" = "warn" ]; then
		_wstr="$(json_str "$_cmsg")"
		if [ -n "$_NSS_WARNINGS_JSON" ]; then
			_NSS_WARNINGS_JSON="${_NSS_WARNINGS_JSON},${_wstr}"
		else
			_NSS_WARNINGS_JSON="${_wstr}"
		fi
	elif [ "$_clvl" = "error" ]; then
		_estr="$(json_str "$_cmsg")"
		if [ -n "$_NSS_ERRORS_JSON" ]; then
			_NSS_ERRORS_JSON="${_NSS_ERRORS_JSON},${_estr}"
		else
			_NSS_ERRORS_JSON="${_estr}"
		fi
	fi

	_NSS_TEXT_LINES="${_NSS_TEXT_LINES}$(printf '  [%-5s] %-28s %s' "$(printf '%s' "$_clvl" | tr 'a-z' 'A-Z')" "$_cid" "$_cmsg")
"
	if [ -n "$_crem" ]; then
		_NSS_TEXT_LINES="${_NSS_TEXT_LINES}$(printf '          Remediation: %s' "$_crem")
"
	fi
}

# Check if any enabled rule uses geosite or inline domain (single uci show pass)
_nss_has_domain_rules() {
	os_uci -q show opensplit 2>/dev/null | awk '
		{
			if (index($0, "opensplit.") != 1) next
			rest = substr($0, 11)
			eq = index(rest, "=")
			if (eq <= 1) next
			lhs = substr(rest, 1, eq - 1)
			rhs = substr(rest, eq + 1)
			gsub(/^[\047"]|[\047"]$/, "", rhs)
			dot = index(lhs, ".")
			if (dot == 0) {
				if (rhs == "rule") is_rule[lhs] = 1
			} else {
				sec = substr(lhs, 1, dot - 1)
				opt = substr(lhs, dot + 1)
				if (opt == "enabled") {
					low = tolower(rhs)
					en[sec] = (low == "1" || low == "true" || low == "yes" || low == "on") ? 1 : 0
				} else if ((opt == "geosite" || opt == "domain") && rhs != "") {
					has_dom[sec] = 1
				}
			}
		}
		END {
			for (s in is_rule) {
				if ((!(s in en) || en[s] == 1) && (s in has_dom)) exit 0
			}
			exit 1
		}'
}

_nss_run_audit() {
	_NSS_CFG_MODE="$(uci_get_option opensplit main nss_mode auto)"
	_NSS_STACK="$(nss_detect_stack "$_NSS_CFG_MODE")"
	_NSS_WIFI_ACTIVE="$(nss_is_wifi_nss_active "$_NSS_STACK")"
	_NSS_HW_FLOWS="$(nss_get_hw_offload_flows "$_NSS_STACK")"
	_NSS_CNT_OK=0
	_NSS_CNT_INFO=0
	_NSS_CNT_WARN=0
	_NSS_CNT_ERROR=0
	_NSS_CHECKS_JSON=""
	_NSS_WARNINGS_JSON=""
	_NSS_ERRORS_JSON=""
	_NSS_TEXT_LINES=""

	if [ "$_NSS_STACK" = "off" ]; then
		_nss_add_check "nss_mode_off" "info" "NSS audit disabled (nss_mode=off)" ""
		_NSS_AGG_STATUS="ok"
		return 0
	fi

	# 1. debugfs_mounted (ppe-nss, nss-ecm)
	if [ "$_NSS_STACK" = "ppe-nss" ] || [ "$_NSS_STACK" = "nss-ecm" ]; then
		_dbg_dir="${SYS_ROOT}/sys/kernel/debug"
		if [ -d "$_dbg_dir" ] && [ -n "$(ls -A "$_dbg_dir" 2>/dev/null || true)" ]; then
			_nss_add_check "debugfs_mounted" "ok" "debugfs is mounted and readable at /sys/kernel/debug" ""
		else
			_nss_add_check "debugfs_mounted" "info" "debugfs is not mounted or empty at /sys/kernel/debug" "Run: mount -t debugfs none /sys/kernel/debug"
		fi
	fi

	# 2. fw4 flow_offloading & flow_offloading_hw (OPPOSITE expectations for ppe-nss vs nss-ecm!)
	_fw_off="$(uci_get_bool firewall '@defaults[0]' flow_offloading 0)"
	_fw_hw="$(uci_get_bool firewall '@defaults[0]' flow_offloading_hw 0)"

	if [ "$_NSS_STACK" = "ppe-nss" ]; then
		if [ "$_fw_off" = "1" ] && [ "$_fw_hw" = "1" ]; then
			_nss_add_check "fw4_flow_offloading" "ok" "fw4 hardware flow offloading is enabled (flow_offloading=1, flow_offloading_hw=1)" ""
		else
			_nss_add_check "fw4_flow_offloading" "error" \
				"fw4 hardware flow offloading is disabled (flow_offloading=${_fw_off}, flow_offloading_hw=${_fw_hw}); PPE & Wi-Fi NSS route offload require both=1 on ppe-nss" \
				"Run: uci set firewall.@defaults[0].flow_offloading='1' && uci set firewall.@defaults[0].flow_offloading_hw='1' && uci commit firewall && /etc/init.d/firewall restart"
		fi
	elif [ "$_NSS_STACK" = "nss-ecm" ]; then
		if [ "$_fw_off" = "0" ] && [ "$_fw_hw" = "0" ]; then
			_nss_add_check "fw4_flow_offloading_conflict" "ok" "fw4 flow offloading is disabled (no nf_flow_table conflict with qca-nss-ecm)" ""
		else
			_nss_add_check "fw4_flow_offloading_conflict" "error" \
				"fw4 flow offloading is enabled (flow_offloading=${_fw_off}, flow_offloading_hw=${_fw_hw}), which conflicts with qca-nss-ecm!" \
				"Run: uci set firewall.@defaults[0].flow_offloading='0' && uci set firewall.@defaults[0].flow_offloading_hw='0' && uci commit firewall && /etc/init.d/firewall restart"
		fi
	fi

	# 3. Wi-Fi NSS driver checks
	if [ "$_NSS_STACK" = "ppe-nss" ]; then
		_ath_off="missing"
		if [ -r "${SYS_ROOT}/sys/module/ath11k/parameters/nss_offload" ]; then
			_ath_off="$(cat "${SYS_ROOT}/sys/module/ath11k/parameters/nss_offload" 2>/dev/null | tr -d ' \t\r\n')"
		fi
		_nss_boot="missing"
		for _bf in "${SYS_ROOT}/sys/kernel/debug"/*.nss/boot; do
			if [ -r "$_bf" ]; then
				_nss_boot="$(cat "$_bf" 2>/dev/null | tr -d ' \t\r\n')"
				break
			fi
		done
		_pending_warn=0
		if [ -e "${SYS_ROOT}/etc/nss-wifi.pending" ]; then
			_up="$(_read_uptime_sec)"
			if [ "$_up" -gt 120 ]; then
				_pending_warn=1
			fi
		fi

		if [ "$_pending_warn" = "1" ]; then
			_nss_add_check "wifi_nss_ppe" "warn" \
				"Stale /etc/nss-wifi.pending detected (uptime > 120s): Wi-Fi NSS hang guard tripped; Wi-Fi fell back to host path" \
				"Inspect 'logread -e nss-wifi'; remove /etc/nss-wifi.pending only after fixing firmware/driver and rebooting (NEVER restart nss-wifi live)"
		elif _is_kernel_bool_true "$_ath_off" && { [ "$_nss_boot" = "1" ] || [ "$_nss_boot" = "missing" ]; }; then
			_nss_add_check "wifi_nss_ppe" "ok" "Wi-Fi NSS offload active (ath11k nss_offload=${_ath_off}, nss boot=${_nss_boot}, hw_offload_flows=${_NSS_HW_FLOWS})" ""
		else
			_nss_add_check "wifi_nss_ppe" "warn" \
				"Wi-Fi NSS offload inactive (ath11k nss_offload=${_ath_off}, nss boot=${_nss_boot})" \
				"Verify kmod-nss-wifi-drv and /etc/init.d/nss-wifi boot logs"
		fi
	elif [ "$_NSS_STACK" = "nss-ecm" ]; then
		if [ "$_NSS_WIFI_ACTIVE" = "1" ]; then
			_nss_add_check "wifi_nss_ecm" "ok" "NSS-ECM Wi-Fi offload detected (active ECM connections=${_NSS_HW_FLOWS})" ""
		else
			_nss_add_check "wifi_nss_ecm" "info" "Wi-Fi NSS offload indicator not detected (ath11k nss_offload!=1 and no qca-nss-drv wifi stats)" "Verify firmware includes ath11k NSS Wi-Fi offload support if needed"
		fi
	fi

	# 4. bridge-nf-call-iptables / ip6tables (ALL stacks)
	_bnf4="$(_read_sysctl net.bridge.bridge-nf-call-iptables 2>/dev/null || true)"
	_bnf6="$(_read_sysctl net.bridge.bridge-nf-call-ip6tables 2>/dev/null || true)"
	if [ -z "$_bnf4" ] && [ -z "$_bnf6" ]; then
		_nss_add_check "bridge_nf_call" "ok" "br_netfilter bridge-nf-call sysctls not present (L2 bridge frames stay out of L3 netfilter)" ""
	elif [ "${_bnf4:-0}" = "0" ] && [ "${_bnf6:-0}" = "0" ]; then
		_nss_add_check "bridge_nf_call" "ok" "bridge-nf-call-iptables=0 and bridge-nf-call-ip6tables=0 (PPE/NSS bridge isolation preserved)" ""
	else
		_bnf_lvl="warn"
		if [ "$_NSS_STACK" = "ppe-nss" ]; then
			_bnf_lvl="error"
		fi
		_nss_add_check "bridge_nf_call" "$_bnf_lvl" \
			"bridge-nf-call is enabled (iptables=${_bnf4:-unset}, ip6tables=${_bnf6:-unset}), breaking NSS bridge zone isolation and PPE switchdev" \
			"Set net.bridge.bridge-nf-call-iptables=0 and net.bridge.bridge-nf-call-ip6tables=0 in /etc/sysctl.conf"
	fi

	# 5. NAT66 conflict check (ppe-nss)
	if [ "$_NSS_STACK" = "ppe-nss" ] && command -v nft >/dev/null 2>&1; then
		_fw4_rules="$(nft list table inet fw4 2>/dev/null || true)"
		if printf '%s\n' "$_fw4_rules" | grep -E 'ip6.*masquerade|meta nfproto ipv6.*masquerade' >/dev/null 2>&1; then
			_nss_add_check "nat66_conflict" "warn" \
				"IPv6 masquerade (NAT66) detected in table inet fw4; nss_flow.c rejects NAT66 Wi-Fi offload on ppe-nss" \
				"Disable IPv6 masquerading (masq6) in firewall zones and use native IPv6 PD routing"
		else
			_nss_add_check "nat66_conflict" "ok" "No IPv6 NAT66 masquerade detected in table inet fw4" ""
		fi
	fi

	# 6. Single-arm sysctls & IPv6 nd-redirect drop check (when single-arm gw active)
	if [ "${OPENSPLIT_GATEWAYS_LOADED:-0}" = "1" ]; then
		_sa_devs="${SINGLE_ARM_DEVS:-}"
	else
		_sa_devs="$(_nss_collect_single_arm_devs)"
	fi
	if [ -n "$_sa_devs" ]; then
		_sa_bad=""
		for _dev in $_sa_devs; do
			_sr="$(_read_sysctl "net.ipv4.conf.${_dev}.send_redirects" 2>/dev/null || true)"
			_ar4="$(_read_sysctl "net.ipv4.conf.${_dev}.accept_redirects" 2>/dev/null || true)"
			_ar6="$(_read_sysctl "net.ipv6.conf.${_dev}.accept_redirects" 2>/dev/null || true)"
			_rpf="$(_read_sysctl "net.ipv4.conf.${_dev}.rp_filter" 2>/dev/null || true)"
			_svm="$(_read_sysctl "net.ipv4.conf.${_dev}.src_valid_mark" 2>/dev/null || true)"

			[ "${_sr:-1}" = "0" ] || _sa_bad="${_sa_bad} ${_dev}.send_redirects=${_sr:-unset}"
			[ "${_ar4:-1}" = "0" ] || _sa_bad="${_sa_bad} ${_dev}.accept_redirects(v4)=${_ar4:-unset}"
			[ "${_ar6:-1}" = "0" ] || _sa_bad="${_sa_bad} ${_dev}.accept_redirects(v6)=${_ar6:-unset}"
			if [ "${_rpf:-1}" != "2" ] && [ "${_rpf:-1}" != "0" ]; then
				_sa_bad="${_sa_bad} ${_dev}.rp_filter=${_rpf:-unset}"
			fi
			[ "${_svm:-0}" = "1" ] || _sa_bad="${_sa_bad} ${_dev}.src_valid_mark=${_svm:-unset}"
		done

		# Verify nd-redirect drop rule by listing ONLY chain output (avoids dumping huge GeoIP sets)
		_nd_ok=1
		if command -v nft >/dev/null 2>&1; then
			_os_tbl="$(nft list chain inet opensplit output 2>/dev/null || true)"
			if [ -z "$_os_tbl" ]; then
				_os_tbl="$(nft list table inet opensplit 2>/dev/null || true)"
			fi
			if [ -n "$_os_tbl" ]; then
				if ! printf '%s\n' "$_os_tbl" | grep -q 'nd-redirect'; then
					_nd_ok=0
					_sa_bad="${_sa_bad} missing_icmpv6_nd_redirect_drop"
				fi
			fi
		fi

		if [ -z "$_sa_bad" ] && [ "$_nd_ok" = "1" ]; then
			_nss_add_check "single_arm_sysctl" "ok" "Single-arm sysctls and IPv6 nd-redirect drop verified for: $(echo $_sa_devs)" ""
		else
			_nss_add_check "single_arm_sysctl" "error" \
				"Single-arm sysctl/redirect guard incomplete:${_sa_bad}" \
				"Run 'opensplit reload' to apply /etc/sysctl.d/90-opensplit.conf and table inet opensplit output chain"
		fi
	fi

	# 7. conntrack CLI availability
	if command -v conntrack >/dev/null 2>&1; then
		_nss_add_check "conntrack_cli" "ok" "conntrack CLI is installed (targeted per-gateway mark teardown enabled)" ""
	else
		_nss_add_check "conntrack_cli" "warn" \
			"conntrack CLI is not installed; failover cannot immediately tear down stale [OFFLOAD] gateway flows" \
			"Install package 'conntrack' (apk add conntrack or opkg install conntrack)"
	fi

	# 8. dnsmasq nftset support (when GeoSite/domain rules exist)
	if _nss_has_domain_rules; then
		if command -v dnsmasq >/dev/null 2>&1 && dnsmasq --version 2>/dev/null | grep -q 'nftset'; then
			_nss_add_check "dnsmasq_nftset" "ok" "dnsmasq-full with nftset support is available" ""
		else
			_nss_add_check "dnsmasq_nftset" "warn" \
				"dnsmasq lacks nftset support; GeoSite and inline domain rules will be inactive" \
				"Replace dnsmasq with dnsmasq-full (apk add dnsmasq-full or opkg install dnsmasq-full)"
		fi
	fi

	if [ "$_NSS_CNT_ERROR" -gt 0 ]; then
		_NSS_AGG_STATUS="error"
	elif [ "$_NSS_CNT_WARN" -gt 0 ]; then
		_NSS_AGG_STATUS="warn"
	else
		_NSS_AGG_STATUS="ok"
	fi
}

# Print full check-nss JSON matching docs/ARCHITECTURE.md §10.2
nss_check_json() {
	_nss_run_audit
	printf '{"configured_mode":%s,"detected_stack":%s,"status":%s,"wifi_nss_active":%s,"hw_offload_flows":%s,"summary":{"ok":%s,"info":%s,"warn":%s,"error":%s},"checks":[%s]}\n' \
		"$(json_str "$_NSS_CFG_MODE")" \
		"$(json_str "$_NSS_STACK")" \
		"$(json_str "$_NSS_AGG_STATUS")" \
		"$(json_bool "$_NSS_WIFI_ACTIVE")" \
		"$_NSS_HW_FLOWS" \
		"$_NSS_CNT_OK" \
		"$_NSS_CNT_INFO" \
		"$_NSS_CNT_WARN" \
		"$_NSS_CNT_ERROR" \
		"$_NSS_CHECKS_JSON"
}

# Print compact "nss" JSON object matching state.json schema (docs/ARCHITECTURE.md §9)
nss_get_summary_json() {
	_nss_run_audit
	printf '{"configured_mode":%s,"detected_stack":%s,"status":%s,"wifi_nss_active":%s,"hw_offload_flows":%s,"warnings":[%s],"errors":[%s]}' \
		"$(json_str "$_NSS_CFG_MODE")" \
		"$(json_str "$_NSS_STACK")" \
		"$(json_str "$_NSS_AGG_STATUS")" \
		"$(json_bool "$_NSS_WIFI_ACTIVE")" \
		"$_NSS_HW_FLOWS" \
		"$_NSS_WARNINGS_JSON" \
		"$_NSS_ERRORS_JSON"
}

# Lightweight refresh of hw_offload_flows inside an existing NSS summary JSON string
nss_refresh_summary_hw_flows() {
	_cached_json="$1"
	_stack="${_NSS_STACK:-}"
	if [ -z "$_stack" ]; then
		_stack="$(nss_detect_stack)"
	fi
	_hwf="$(nss_get_hw_offload_flows "$_stack")"
	printf '%s' "$_cached_json" | awk -v hwf="$_hwf" '{
		sub(/"hw_offload_flows":[0-9]+/, "\"hw_offload_flows\":" hwf)
		printf "%s", $0
	}'
}

# Human-readable check-nss doctor report
nss_check_human() {
	_nss_run_audit
	printf 'OpenSplit Qualcomm PPE/NSS Compatibility Doctor\n'
	printf '===============================================\n'
	printf 'Configured Mode : %s\n' "$_NSS_CFG_MODE"
	printf 'Detected Stack  : %s\n' "$_NSS_STACK"
	printf 'Overall Status  : %s\n' "$_NSS_AGG_STATUS"
	printf 'Wi-Fi NSS Active: %s\n' "$(json_bool "$_NSS_WIFI_ACTIVE")"
	printf 'HW Offload Flows: %s\n' "$_NSS_HW_FLOWS"
	printf 'Summary         : ok=%s info=%s warn=%s error=%s\n' \
		"$_NSS_CNT_OK" "$_NSS_CNT_INFO" "$_NSS_CNT_WARN" "$_NSS_CNT_ERROR"
	printf '\nChecks:\n'
	printf '%s' "$_NSS_TEXT_LINES"
}

# Unified entry point for CLI `opensplit check-nss [--json]`
nss_check() {
	if [ "${1:-}" = "--json" ]; then
		nss_check_json
	else
		nss_check_human
	fi
	if [ "$_NSS_AGG_STATUS" = "error" ]; then
		return 1
	fi
	return 0
}
