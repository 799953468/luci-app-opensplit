#!/bin/sh
# OpenSplit policy routing, fwmark/table allocator, and IPv6 PD collector
# (POSIX sh / BusyBox ash compatible).
#
# Reference: docs/ARCHITECTURE.md §4, §5.3 & docs/NSS_GUIDE.md §3.2, §5

if [ "${_OPENSPLIT_ROUTE_LOADED:-0}" = "1" ] && [ "${OPENSPLIT_RELOAD_ROUTE:-0}" != "1" ]; then
	return 0 2>/dev/null || exit 0
fi
_OPENSPLIT_ROUTE_LOADED=1

. "${OPENSPLIT_LIB_DIR:-/usr/lib/opensplit}/common.sh"

# ------------------------------------------------------------------------------
# Gateway Runtime Status Persistence ($OPENSPLIT_STATE_DIR/gw_status.<id>.<fam>)
# ------------------------------------------------------------------------------

route_get_gw_status() {
	_gw_id="$1"
	_fam="$2"
	_sf="${OPENSPLIT_STATE_DIR}/gw_status.${_gw_id}.${_fam}"
	if [ -r "$_sf" ]; then
		_st="$(cat "$_sf" 2>/dev/null | tr -d ' \t\r\n')"
		case "$_st" in
			up|down)
				printf '%s\n' "$_st"
				return 0
				;;
		esac
	fi
	# Default before watchdog marks a gateway down is "up"
	echo "up"
}

route_set_gw_status() {
	_gw_id="$1"
	_fam="$2"
	_st="$3"
	case "$_st" in
		up|down) ;;
		*) return 1 ;;
	esac
	ensure_dir "$OPENSPLIT_STATE_DIR"
	atomic_write_file "${OPENSPLIT_STATE_DIR}/gw_status.${_gw_id}.${_fam}" "${_st}
"
}

# ------------------------------------------------------------------------------
# Global Mark & LAN Device Resolution
# ------------------------------------------------------------------------------

route_load_globals() {
	OPENSPLIT_MARK_MASK="$(uci_get_option opensplit main mark_mask 0x00ff0000)"
	if ! is_valid_hex32 "$OPENSPLIT_MARK_MASK"; then
		log_warn "Invalid mark_mask '${OPENSPLIT_MARK_MASK}', falling back to 0x00ff0000"
		OPENSPLIT_MARK_MASK="0x00ff0000"
	fi
	OPENSPLIT_CLEAR_MASK="$(compute_clear_mask "$OPENSPLIT_MARK_MASK")"

	OPENSPLIT_DIRECT_MARK="$(uci_get_option opensplit main direct_mark 0x00fe0000)"
	if ! is_valid_hex32 "$OPENSPLIT_DIRECT_MARK" || ! hex_within_mask "$OPENSPLIT_DIRECT_MARK" "$OPENSPLIT_MARK_MASK"; then
		log_warn "Invalid direct_mark '${OPENSPLIT_DIRECT_MARK}', falling back to 0x00fe0000"
		OPENSPLIT_DIRECT_MARK="0x00fe0000"
	fi

	OPENSPLIT_DEFAULT_POLICY="$(uci_get_option opensplit main default_policy direct)"
	OPENSPLIT_DNS_SPLIT="$(uci_get_bool opensplit main dns_split 1)"

	# Resolve LAN ingress devices
	OPENSPLIT_LAN_DEVS=""
	_raw_lans="$(uci_get_list opensplit main lan_ifaces)"
	if [ -z "$_raw_lans" ]; then
		_raw_lans="br-lan"
	fi
	for _lif in $_raw_lans; do
		_ldev="$(resolve_iface_dev "$_lif")"
		if [ -n "$_ldev" ] && is_valid_iface "$_ldev"; then
			case " $OPENSPLIT_LAN_DEVS " in
				*" $_ldev "*) ;;
				*) OPENSPLIT_LAN_DEVS="${OPENSPLIT_LAN_DEVS}${OPENSPLIT_LAN_DEVS:+ }${_ldev}" ;;
			esac
		fi
	done
	if [ -z "$OPENSPLIT_LAN_DEVS" ]; then
		OPENSPLIT_LAN_DEVS="br-lan"
	fi
}

# ------------------------------------------------------------------------------
# Gateway Discovery, Validation, Table & fwmark Allocation
# ------------------------------------------------------------------------------

_is_forbidden_rt_table() {
	case "$1" in
		0|253|254|255) return 0 ;;
		*) return 1 ;;
	esac
}

_is_valid_manual_rt_table() {
	_t="$1"
	is_valid_uint "$_t" || return 1
	_is_forbidden_rt_table "$_t" && return 1
	if [ "$_t" -ge 200 ] && [ "$_t" -le 250 ]; then
		return 0
	fi
	if [ "$_t" -ge 300 ] && [ "$_t" -le 999 ]; then
		return 0
	fi
	return 1
}

_resolve_v4_neigh_info() {
	_ip="$1"
	_pref_dev="${2:-}"
	if [ -z "$_ip" ]; then
		return 1
	fi

	_res=""
	if command -v ip >/dev/null 2>&1; then
		_res="$(ip -4 neigh show "$_ip" 2>/dev/null | awk -v ip="$_ip" -v pref_dev="$_pref_dev" '
			function state_rank(st) {
				if (st == "REACHABLE") return 60
				if (st == "PERMANENT") return 50
				if (st == "DELAY")     return 40
				if (st == "PROBE")     return 30
				if (st == "STALE")     return 20
				return 10
			}
			BEGIN { best_score = -1; best_mac = ""; best_dev = "" }
			$1 == ip {
				st = $NF
				if (st == "FAILED" || st == "INCOMPLETE" || st == "NONE") next
				dev = ""; mac = ""
				for (i = 2; i <= NF; i++) {
					if ($i == "dev" && i < NF) dev = $(i+1)
					if ($i == "lladdr" && i < NF) mac = tolower($(i+1))
				}
				if (mac !~ /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/ || mac == "00:00:00:00:00:00") next
				score = state_rank(st)
				if (pref_dev != "" && dev == pref_dev) score += 100
				if (score > best_score) {
					best_score = score
					best_mac = mac
					best_dev = dev
				}
			}
			END {
				if (best_mac != "") {
					printf "%s|%s\n", best_mac, best_dev
				}
			}')"
	fi

	# Passive fallback: /tmp/dhcp.leases (<expiry> <mac> <ip> <host> ...)
	if [ -z "$_res" ] && [ -r "${SYS_ROOT}/tmp/dhcp.leases" ]; then
		_lmac="$(awk -v ip="$_ip" '
			$3 == ip {
				m = tolower($2)
				if (m ~ /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/ && m != "00:00:00:00:00:00") {
					print m
					exit
				}
			}' "${SYS_ROOT}/tmp/dhcp.leases" 2>/dev/null || true)"
		if [ -n "$_lmac" ]; then
			_res="${_lmac}|"
		fi
	fi

	# Passive fallback: /etc/ethers (<mac> <ip_or_host>)
	if [ -z "$_res" ] && [ -r "${SYS_ROOT}/etc/ethers" ]; then
		_emac="$(awk -v ip="$_ip" '
			!/^[ \t]*#/ && NF >= 2 && $2 == ip {
				m = tolower($1)
				if (m ~ /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/ && m != "00:00:00:00:00:00") {
					print m
					exit
				}
			}' "${SYS_ROOT}/etc/ethers" 2>/dev/null || true)"
		if [ -n "$_emac" ]; then
			_res="${_emac}|"
		fi
	fi

	if [ -n "$_res" ]; then
		printf '%s\n' "$_res"
		return 0
	fi
	return 1
}

# Discover directly-connected Linux device for an on-link IPv4 address (ignores routes via a gateway)
_resolve_v4_route_dev() {
	_ip="$1"
	if [ -z "$_ip" ] || ! command -v ip >/dev/null 2>&1; then
		return 1
	fi
	_rdev="$(ip -4 route get "$_ip" 2>/dev/null | head -n 1 | awk '
		{
			has_via = 0; dev = ""
			for (i = 1; i <= NF; i++) {
				if ($i == "via") has_via = 1
				if ($i == "dev" && i < NF) dev = $(i+1)
			}
			if (!has_via && dev != "" && dev != "lo") print dev
		}')"
	if [ -n "$_rdev" ] && is_valid_iface "$_rdev"; then
		printf '%s\n' "$_rdev"
		return 0
	fi
	return 1
}

_resolve_gw_mac_from_neigh() {
	_ip="$1"
	_fam="$2"
	_pref_dev="${3:-}"
	if [ -z "$_ip" ]; then
		return 1
	fi
	if [ "$_fam" = "v4" ]; then
		_info="$(_resolve_v4_neigh_info "$_ip" "$_pref_dev" || true)"
		_mac="${_info%%|*}"
		if is_valid_mac "$_mac"; then
			printf '%s\n' "$_mac"
			return 0
		fi
		return 1
	fi

	if ! command -v ip >/dev/null 2>&1; then
		return 1
	fi
	_lip="$(printf '%s' "$_ip" | tr 'A-F' 'a-f')"
	_mac="$(ip -6 neigh show "$_ip" 2>/dev/null | awk -v ip="$_lip" -v pref_dev="$_pref_dev" '
		function state_rank(st) {
			if (st == "REACHABLE") return 60
			if (st == "PERMANENT") return 50
			if (st == "DELAY")     return 40
			if (st == "PROBE")     return 30
			if (st == "STALE")     return 20
			return 10
		}
		BEGIN { best_score = -1; best_mac = "" }
		{
			addr = tolower($1)
			sub(/%.*$/, "", addr)
			if (addr != ip) next
			st = $NF
			if (st == "FAILED" || st == "INCOMPLETE" || st == "NONE") next
			dev = ""; mac = ""
			for (i = 2; i <= NF; i++) {
				if ($i == "dev" && i < NF) dev = $(i+1)
				if ($i == "lladdr" && i < NF) mac = tolower($(i+1))
			}
			if (mac !~ /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/ || mac == "00:00:00:00:00:00") next
			score = state_rank(st)
			if (pref_dev != "" && dev == pref_dev) score += 100
			if (score > best_score) {
				best_score = score
				best_mac = mac
			}
		}
		END { if (best_mac != "") print best_mac }')"
	if is_valid_mac "$_mac"; then
		printf '%s\n' "$_mac"
		return 0
	fi
	return 1
}

# Trigger a quick 1-packet ARP probe for an IPv4 neighbor when cache is cold
_probe_v4_neigh() {
	_pv4_ip="$1"
	_pv4_dev="${2:-}"
	if [ "$OPENSPLIT_DRY_RUN" = "1" ] || [ -z "$_pv4_ip" ] || ! command -v ping >/dev/null 2>&1; then
		return 0
	fi
	_pv4_err=""
	if [ -n "$_pv4_dev" ]; then
		_pv4_err="$(ping -4 -c 1 -W 1 -I "$_pv4_dev" "$_pv4_ip" 2>&1 >/dev/null)" || true
	else
		_pv4_err="$(ping -4 -c 1 -W 1 "$_pv4_ip" 2>&1 >/dev/null)" || true
	fi
	case "$_pv4_err" in
		*[Uu]nrecognized*|*[Ii]nvalid*|*[Ii]llegal*|*[Uu]sage:*)
			if [ -n "$_pv4_dev" ]; then
				ping -c 1 -W 1 -I "$_pv4_dev" "$_pv4_ip" >/dev/null 2>&1 || true
			else
				ping -c 1 -W 1 "$_pv4_ip" >/dev/null 2>&1 || true
			fi
			;;
	esac
	return 0
}

# Solicit link-local IPv6 replies on a device to populate the IPv6 neighbor table
_probe_v6_neigh() {
	_pv6_dev="$1"
	if [ "$OPENSPLIT_DRY_RUN" = "1" ] || [ -z "$_pv6_dev" ]; then
		return 0
	fi
	if command -v ping >/dev/null 2>&1; then
		_pv6_err="$(ping -6 -c 1 -W 1 -I "$_pv6_dev" ff02::1 2>&1 >/dev/null)" || true
		case "$_pv6_err" in
			*[Uu]nrecognized*|*[Ii]nvalid*|*[Ii]llegal*|*[Uu]sage:*|*"not found"*)
				if command -v ping6 >/dev/null 2>&1; then
					ping6 -c 1 -W 1 -I "$_pv6_dev" ff02::1 >/dev/null 2>&1 || true
				fi
				;;
		esac
	elif command -v ping6 >/dev/null 2>&1; then
		ping6 -c 1 -W 1 -I "$_pv6_dev" ff02::1 >/dev/null 2>&1 || true
	fi
	return 0
}

# List IPv6 neighbor candidates for a MAC address (optionally constrained to a Linux device),
# sorted best-first as: "<score>|<ipv6>|<dev>|<scope>"
# Preference: link-local (fe80:: with dev) > ULA (fc00::/7) > GUA, then neighbor state & router flag.
_list_v6_candidates_from_mac() {
	_mac="$(normalize_mac "$1")"
	_pref_dev="${2:-}"
	if [ -z "$_mac" ] || ! command -v ip >/dev/null 2>&1; then
		return 1
	fi

	ip -6 neigh show 2>/dev/null | awk -v target_mac="$_mac" -v pref_dev="$_pref_dev" '
		function state_rank(st) {
			if (st == "REACHABLE") return 60
			if (st == "PERMANENT") return 50
			if (st == "DELAY")     return 40
			if (st == "PROBE")     return 30
			if (st == "STALE")     return 20
			return 10
		}
		{
			ip6 = tolower($1)
			sub(/%.*$/, "", ip6)
			if (index(ip6, ":") == 0) next
			if (ip6 ~ /^ff/ || ip6 == "::" || ip6 == "::1") next
			st = $NF
			if (st == "FAILED" || st == "INCOMPLETE" || st == "NONE") next
			dev = ""; mac = ""; is_rtr = 0
			for (i = 2; i <= NF; i++) {
				if ($i == "dev" && i < NF) dev = $(i+1)
				else if ($i == "lladdr" && i < NF) mac = tolower($(i+1))
				else if ($i == "router") is_rtr = 1
			}
			if (mac != target_mac) next
			if (pref_dev != "" && dev != "" && dev != pref_dev) next

			eff_dev = (dev != "") ? dev : pref_dev
			if (ip6 ~ /^fe[89ab][0-9a-f]:/) {
				if (eff_dev == "") next
				scope = "link-local"
				base = 300
			} else if (ip6 ~ /^f[cd][0-9a-f]{2}:/) {
				scope = "ula"
				base = 200
			} else {
				scope = "global"
				base = 100
			}
			score = base + state_rank(st) + (is_rtr ? 10 : 0)
			if (!(ip6 in best_score) || score > best_score[ip6]) {
				best_score[ip6] = score
				best_dev[ip6] = eff_dev
				best_scope[ip6] = scope
			}
		}
		END {
			for (ip6 in best_score) {
				printf "%04d|%s|%s|%s\n", best_score[ip6], ip6, best_dev[ip6], best_scope[ip6]
			}
		}' | sort -r
}

# Resolve a gateway IPv6 next-hop from its IPv4 address (and optional dev / mac).
# Populates global variables:
#   ROUTE_RES_IPV6        Best resolved IPv6 address (or empty)
#   ROUTE_RES_DEV         Resolved Linux device (preserves input dev if given)
#   ROUTE_RES_MAC         Resolved lowercase MAC (preserves input mac if given)
#   ROUTE_RES_SCOPE       "link-local" | "ula" | "global" | ""
#   ROUTE_RES_CANDIDATES  Newline-separated list of all candidate IPv6 addresses
# If a Linux netdev is enslaved to a bridge (e.g. lan4 inside br-lan), resolve and
# print the L3 bridge master interface name (e.g. br-lan); returns 1 otherwise.
_resolve_bridge_master() {
	_bm_if="$1"
	[ -n "$_bm_if" ] || return 1
	_bm_path="${SYS_ROOT}/sys/class/net/${_bm_if}/master"
	if [ -L "$_bm_path" ]; then
		_bm_tgt="$(readlink "$_bm_path" 2>/dev/null || true)"
		_bm_dev="$(basename "$_bm_tgt" 2>/dev/null || true)"
		if [ -n "$_bm_dev" ] && [ "$_bm_dev" != "$_bm_if" ] && is_valid_iface "$_bm_dev"; then
			if [ -d "${SYS_ROOT}/sys/class/net/${_bm_if}/brport" ] || [ -d "${SYS_ROOT}/sys/class/net/${_bm_dev}/bridge" ]; then
				printf '%s\n' "$_bm_dev"
				return 0
			fi
		fi
	fi
	return 1
}

route_resolve_gw_ipv6_from_ipv4() {
	_r_ipv4="$1"
	_r_dev="${2:-}"
	_r_mac="${3:-}"
	_r_active="${4:-0}"

	if [ -n "$_r_dev" ]; then
		_r_master="$(_resolve_bridge_master "$_r_dev" || true)"
		if [ -n "$_r_master" ]; then
			_r_dev="$_r_master"
		fi
	fi

	ROUTE_RES_IPV6=""
	ROUTE_RES_DEV="$_r_dev"
	ROUTE_RES_MAC=""
	ROUTE_RES_SCOPE=""
	ROUTE_RES_CANDIDATES=""

	if [ -n "$_r_mac" ] && is_valid_mac "$_r_mac"; then
		ROUTE_RES_MAC="$(normalize_mac "$_r_mac")"
	fi

	# Step 1: Resolve MAC and egress device from IPv4 neighbor table
	if [ -n "$_r_ipv4" ] && is_valid_ipv4 "$_r_ipv4"; then
		if [ -z "$ROUTE_RES_MAC" ] || [ -z "$ROUTE_RES_DEV" ]; then
			_v4_info="$(_resolve_v4_neigh_info "$_r_ipv4" "$ROUTE_RES_DEV" || true)"
			if [ -z "$_v4_info" ] && [ "$_r_active" = "1" ]; then
				if [ -z "$ROUTE_RES_DEV" ]; then
					_rdev_hint="$(_resolve_v4_route_dev "$_r_ipv4" || true)"
					[ -n "$_rdev_hint" ] && ROUTE_RES_DEV="$_rdev_hint"
				fi
				_probe_v4_neigh "$_r_ipv4" "$ROUTE_RES_DEV"
				_v4_info="$(_resolve_v4_neigh_info "$_r_ipv4" "$ROUTE_RES_DEV" || true)"
			fi
			if [ -n "$_v4_info" ]; then
				_found_mac="${_v4_info%%|*}"
				_found_dev="${_v4_info#*|}"
				if [ -z "$ROUTE_RES_MAC" ] && is_valid_mac "$_found_mac"; then
					ROUTE_RES_MAC="$_found_mac"
				fi
				if [ -z "$ROUTE_RES_DEV" ] && [ -n "$_found_dev" ] && is_valid_iface "$_found_dev"; then
					ROUTE_RES_DEV="$_found_dev"
				fi
			fi
			if [ -z "$ROUTE_RES_DEV" ]; then
				_rdev_hint="$(_resolve_v4_route_dev "$_r_ipv4" || true)"
				[ -n "$_rdev_hint" ] && ROUTE_RES_DEV="$_rdev_hint"
			fi
		fi
	fi

	if [ -z "$ROUTE_RES_MAC" ]; then
		return 1
	fi

	# Step 2: Find IPv6 neighbor entries matching the gateway's MAC (and device if known)
	_cands="$(_list_v6_candidates_from_mac "$ROUTE_RES_MAC" "$ROUTE_RES_DEV" || true)"
	if [ -z "$_cands" ] && [ "$_r_active" = "1" ] && [ -n "$ROUTE_RES_DEV" ]; then
		_probe_v6_neigh "$ROUTE_RES_DEV"
		_cands="$(_list_v6_candidates_from_mac "$ROUTE_RES_MAC" "$ROUTE_RES_DEV" || true)"
	fi

	if [ -z "$_cands" ]; then
		return 1
	fi

	# Parse sorted candidates and select the highest-ranked valid IPv6 address
	_cand_ips=""
	_old_ifs="$IFS"
	IFS='
'
	for _cline in $_cands; do
		[ -n "$_cline" ] || continue
		_rest="${_cline#*|}"
		_cip="${_rest%%|*}"
		_rest2="${_rest#*|}"
		_cdev="${_rest2%%|*}"
		_cscope="${_rest2#*|}"
		is_valid_ipv6 "$_cip" || continue

		if [ -z "$ROUTE_RES_IPV6" ]; then
			ROUTE_RES_IPV6="$_cip"
			ROUTE_RES_SCOPE="$_cscope"
			if [ -z "$ROUTE_RES_DEV" ] && [ -n "$_cdev" ] && is_valid_iface "$_cdev"; then
				ROUTE_RES_DEV="$_cdev"
			fi
		fi
		_cand_ips="${_cand_ips}${_cand_ips:+
}${_cip}"
	done
	IFS="$_old_ifs"

	ROUTE_RES_CANDIDATES="$_cand_ips"
	[ -n "$ROUTE_RES_IPV6" ] && return 0
	return 1
}

# Read cached auto-resolved IPv6 for a gateway (keyed by ipv4 and configured iface_dev)
_route_read_auto_v6_cache() {
	_gw_id="$1"
	_key_v4="$2"
	_key_dev="$3"
	_cfile="${OPENSPLIT_STATE_DIR}/gw_auto_v6.${_gw_id}"
	[ -r "$_cfile" ] || return 1

	_line="$(head -n 1 "$_cfile" 2>/dev/null | tr -d '\r' || true)"
	[ -n "$_line" ] || return 1

	_cv4="$(printf '%s\n' "$_line" | awk -F'|' '{print $1}')"
	_c_cfg_dev="$(printf '%s\n' "$_line" | awk -F'|' '{print $2}')"
	_cv6="$(printf '%s\n' "$_line" | awk -F'|' '{print $3}')"
	_cdev="$(printf '%s\n' "$_line" | awk -F'|' '{print $4}')"
	_cmac="$(printf '%s\n' "$_line" | awk -F'|' '{print $5}')"
	_cscope="$(printf '%s\n' "$_line" | awk -F'|' '{print $6}')"

	if [ "$_cv4" != "$_key_v4" ] || [ "$_c_cfg_dev" != "$_key_dev" ]; then
		return 1
	fi
	if ! is_valid_ipv6 "$_cv6"; then
		return 1
	fi
	if is_ipv6_link_local "$_cv6" && [ -z "$_cdev" ]; then
		return 1
	fi

	ROUTE_RES_IPV6="$_cv6"
	ROUTE_RES_DEV="$_cdev"
	ROUTE_RES_MAC="$_cmac"
	ROUTE_RES_SCOPE="$_cscope"
	return 0
}

_route_write_auto_v6_cache() {
	_gw_id="$1"
	_key_v4="$2"
	_key_dev="$3"
	_val_v6="$4"
	_val_dev="$5"
	_val_mac="$6"
	_val_scope="$7"

	[ -n "$_val_v6" ] || return 0
	_cfile="${OPENSPLIT_STATE_DIR}/gw_auto_v6.${_gw_id}"
	_payload="${_key_v4}|${_key_dev}|${_val_v6}|${_val_dev}|${_val_mac}|${_val_scope}"
	if [ -r "$_cfile" ]; then
		_existing="$(head -n 1 "$_cfile" 2>/dev/null | tr -d '\r' || true)"
		if [ "$_existing" = "$_payload" ]; then
			return 0
		fi
	fi
	ensure_dir "$OPENSPLIT_STATE_DIR"
	atomic_write_file "$_cfile" "${_payload}
"
}

# Read previously applied GW_<id>_IPV6 from runtime.env (for detecting auto-v6 changes)
route_get_applied_gw_ipv6() {
	_gw_id="$1"
	_renv="${OPENSPLIT_STATE_DIR}/runtime.env"
	[ -r "$_renv" ] || return 0
	awk -F= -v key="GW_${_gw_id}_IPV6" '
		$1 == key {
			v = $2
			gsub(/^"|"$|\r$/, "", v)
			print v
			exit
		}' "$_renv" 2>/dev/null || true
}

# Extract probe host IP from check_target (icmp/tcp/dns/http)
route_extract_probe_ip() {
	_ctype="$1"
	_target="$2"
	_fam="$3"
	_gw_ip="$4"

	if [ "$_ctype" = "none" ]; then
		return 0
	fi
	if [ -z "$_target" ]; then
		if [ "$_ctype" = "http" ]; then
			return 0
		fi
		printf '%s\n' "$_gw_ip"
		return 0
	fi

	_host="$_target"
	case "$_ctype" in
		http)
			# Strip scheme and path: http://[host]:port/path or http://host:port/path
			_host="${_host#http://}"
			_host="${_host#https://}"
			_host="${_host%%/*}"
			;;
	esac

	# Strip bracketed IPv6 host:port or host:port
	case "$_host" in
		\[*\]:*)
			_host="${_host#\[}"
			_host="${_host%%\]*}"
			;;
		\[*\])
			_host="${_host#\[}"
			_host="${_host%\]}"
			;;
		*:*)
			if [ "$_fam" = "v4" ]; then
				_host="${_host%%:*}"
			fi
			;;
	esac

	if [ "$_fam" = "v4" ]; then
		if is_valid_ipv4 "$_host"; then
			printf '%s\n' "$_host"
		fi
	else
		if is_valid_ipv6 "$_host"; then
			printf '%s\n' "$_host"
		fi
	fi
}

# Load all gateways from UCI, allocate rt_table (201..250) and fwmark (slot << 16),
# determine topology, and compute priority ranks for ip rule (900..999).
# Populates:
#   GW_IDS              (all valid gateway section IDs)
#   GW_ENABLED_IDS      (enabled gateway IDs sorted by ascending priority)
#   SINGLE_ARM_DEVS     (unique single-arm Linux device names)
#   GW_<id>_{NAME,ENABLED,IPV4,IPV6,MAC,IFACE,IFACE_DEV,TOPOLOGY,RT_TABLE,FWMARK,SLOT,PRIORITY,RULE_PRIO,FALLBACK,CHECK_TYPE,CHECK_TARGET_V4,CHECK_TARGET_V6}
route_load_gateways() {
	_gw_auto_v6_probe="${1:-${OPENSPLIT_AUTO_V6_PROBE:-0}}"
	route_load_globals

	GW_IDS=""
	GW_ENABLED_IDS=""
	SINGLE_ARM_DEVS=""

	_raw_gws="$(uci_list_sections opensplit gateway)"
	_used_tables=" 0 253 254 255 "
	_direct_dec="$(hex_to_dec "$OPENSPLIT_DIRECT_MARK")"
	_used_marks=" 0 ${_direct_dec} "

	# Pass 1: collect valid IDs and reserve manually assigned tables & marks
	for _gw in $_raw_gws; do
		if ! is_valid_gw_id "$_gw"; then
			log_warn "Ignoring invalid gateway section ID: $_gw"
			continue
		fi
		GW_IDS="${GW_IDS}${GW_IDS:+ }${_gw}"

		_mtab="$(uci_get_option opensplit "$_gw" rt_table "")"
		if [ -n "$_mtab" ] && _is_valid_manual_rt_table "$_mtab"; then
			case "$_used_tables" in
				*" ${_mtab} "*) ;;
				*) _used_tables="${_used_tables}${_mtab} " ;;
			esac
		fi

		_mmark="$(uci_get_option opensplit "$_gw" fwmark "")"
		if [ -n "$_mmark" ] && is_valid_hex32 "$_mmark" && hex_within_mask "$_mmark" "$OPENSPLIT_MARK_MASK"; then
			_mdec="$(hex_to_dec "$_mmark")"
			case "$_used_marks" in
				*" ${_mdec} "*) ;;
				*) _used_marks="${_used_marks}${_mdec} " ;;
			esac
		fi
	done

	# Pass 2: assign attributes, auto-allocate table/mark/slot
	_next_table=201
	_next_slot=1
	_prio_list=""
	_order=0

	for _gw in $GW_IDS; do
		_order=$((_order + 1))
		_name="$(uci_get_option opensplit "$_gw" name "$_gw")"
		_enabled="$(uci_get_bool opensplit "$_gw" enabled 1)"
		_ipv4="$(uci_get_option opensplit "$_gw" ipv4 "")"
		_ipv6="$(uci_get_option opensplit "$_gw" ipv6 "")"
		_mac="$(uci_get_option opensplit "$_gw" mac "")"
		_iface="$(uci_get_option opensplit "$_gw" iface "")"
		_topo="$(uci_get_option opensplit "$_gw" topology auto)"
		_rtab="$(uci_get_option opensplit "$_gw" rt_table "")"
		_fwm="$(uci_get_option opensplit "$_gw" fwmark "")"
		_prio="$(uci_get_option opensplit "$_gw" priority 100)"
		_fb="$(uci_get_option opensplit "$_gw" fallback_gateway direct)"
		_ctype="$(uci_get_option opensplit "$_gw" check_type tcp)"
		_ct4="$(uci_get_option opensplit "$_gw" check_target_v4 "")"
		_ct6="$(uci_get_option opensplit "$_gw" check_target_v6 "")"
		_cint="$(uci_get_option opensplit "$_gw" check_interval 10)"
		_fthr="$(uci_get_option opensplit "$_gw" fail_threshold 3)"
		_rthr="$(uci_get_option opensplit "$_gw" recover_threshold 2)"
		_cto="$(uci_get_option opensplit "$_gw" check_timeout 3)"
		_v6ind="$(uci_get_bool opensplit "$_gw" ipv6_failover_independent 1)"
		_dns_raw="$(uci_get_option opensplit "$_gw" dns_server "")"

		is_valid_uint "$_prio" || _prio=100
		is_valid_uint "$_cint" && [ "$_cint" -ge 2 ] || _cint=10
		is_valid_uint "$_fthr" && [ "$_fthr" -ge 1 ] || _fthr=3
		is_valid_uint "$_rthr" && [ "$_rthr" -ge 1 ] || _rthr=2
		is_valid_uint "$_cto" && [ "$_cto" -ge 1 ] || _cto=3

		if [ -n "$_ipv4" ] && ! is_valid_ipv4 "$_ipv4"; then
			log_warn "Gateway $_gw has invalid ipv4 '$_ipv4'; ignoring ipv4"
			_ipv4=""
		fi

		_ipv6_auto=0
		case "$_ipv6" in
			auto|AUTO)
				_ipv6_auto=1
				_ipv6=""
				;;
			*)
				if [ -n "$_ipv6" ] && ! is_valid_ipv6 "$_ipv6"; then
					log_warn "Gateway $_gw has invalid ipv6 '$_ipv6'; ignoring ipv6"
					_ipv6=""
				fi
				;;
		esac

		_dev=""
		if [ -n "$_iface" ]; then
			_dev="$(resolve_iface_dev "$_iface")"
			if ! is_valid_iface "$_dev"; then
				log_warn "Gateway $_gw resolved invalid iface '$_dev'"
				_dev=""
			else
				_master_dev="$(_resolve_bridge_master "$_dev" || true)"
				if [ -n "$_master_dev" ]; then
					log_warn "Gateway $_gw iface '$_dev' is a bridge port of '$_master_dev'; using L3 bridge interface '$_master_dev'"
					_dev="$_master_dev"
				fi
			fi
		fi
		_cfg_dev="$_dev"

		# Normalize configured MAC (if any) before auto-v6 / neighbor resolution
		if [ -n "$_mac" ]; then
			if is_valid_mac "$_mac"; then
				_mac="$(normalize_mac "$_mac")"
			else
				log_warn "Gateway $_gw has invalid mac '$_mac'; ignoring"
				_mac=""
			fi
		fi

		# Auto-discover IPv6 next-hop from IPv4 (via neighbor table / MAC) when ipv6='auto'
		if [ "$_ipv6_auto" = "1" ]; then
			if [ -z "$_ipv4" ] && [ -z "$_mac" ]; then
				log_warn "Gateway $_gw has ipv6='auto' without a valid ipv4 or mac; disabling IPv6 for $_gw"
			else
				if route_resolve_gw_ipv6_from_ipv4 "$_ipv4" "$_dev" "$_mac" "$_gw_auto_v6_probe"; then
					_ipv6="$ROUTE_RES_IPV6"
					if [ -z "$_dev" ] && [ -n "$ROUTE_RES_DEV" ] && is_valid_iface "$ROUTE_RES_DEV"; then
						_dev="$ROUTE_RES_DEV"
					fi
					if [ -z "$_mac" ] && [ -n "$ROUTE_RES_MAC" ] && is_valid_mac "$ROUTE_RES_MAC"; then
						_mac="$ROUTE_RES_MAC"
					fi
					_route_write_auto_v6_cache "$_gw" "$_ipv4" "$_cfg_dev" "$_ipv6" "$_dev" "$_mac" "$ROUTE_RES_SCOPE"
					log_debug "Gateway $_gw auto-resolved IPv6 '$_ipv6' (scope=${ROUTE_RES_SCOPE:-unknown}, dev=${_dev:-none}, mac=${_mac:-none}) from IPv4 '$_ipv4'"
				elif _route_read_auto_v6_cache "$_gw" "$_ipv4" "$_cfg_dev"; then
					_ipv6="$ROUTE_RES_IPV6"
					if [ -z "$_dev" ] && [ -n "$ROUTE_RES_DEV" ] && is_valid_iface "$ROUTE_RES_DEV"; then
						_dev="$ROUTE_RES_DEV"
					fi
					if [ -z "$_mac" ] && [ -n "$ROUTE_RES_MAC" ] && is_valid_mac "$ROUTE_RES_MAC"; then
						_mac="$ROUTE_RES_MAC"
					fi
					log_debug "Gateway $_gw reusing cached auto-resolved IPv6 '$_ipv6' for IPv4 '$_ipv4'"
				else
					log_warn "Gateway $_gw has ipv6='auto' but could not resolve IPv6 from ipv4 '${_ipv4}' (will retry on reload/hotplug/watchdog)"
				fi
			fi
		fi

		# Link-local IPv6 strictly requires explicit dev
		if [ -n "$_ipv6" ] && is_ipv6_link_local "$_ipv6" && [ -z "$_dev" ]; then
			log_error "Gateway $_gw uses link-local IPv6 ($_ipv6) without a valid iface; disabling IPv6 for $_gw"
			_ipv6=""
		fi

		# Resolve MAC from neighbor table if still empty
		if [ -z "$_mac" ]; then
			if [ -n "$_ipv4" ]; then
				_mac="$(_resolve_gw_mac_from_neigh "$_ipv4" v4 "$_dev" || true)"
			fi
			if [ -z "$_mac" ] && [ -n "$_ipv6" ]; then
				_mac="$(_resolve_gw_mac_from_neigh "$_ipv6" v6 "$_dev" || true)"
			fi
		fi

		# Determine topology
		if [ "$_topo" = "auto" ]; then
			_topo="dedicated"
			if [ -n "$_dev" ]; then
				case " $OPENSPLIT_LAN_DEVS " in
					*" $_dev "*) _topo="single-arm" ;;
				esac
			fi
		fi

		# Allocate rt_table
		if [ -z "$_rtab" ] || ! _is_valid_manual_rt_table "$_rtab"; then
			if [ -n "$_rtab" ]; then
				log_warn "Gateway $_gw has invalid/reserved rt_table '$_rtab'; auto-allocating"
			fi
			while [ "$_next_table" -le 250 ]; do
				case "$_used_tables" in
					*" ${_next_table} "*)
						_next_table=$((_next_table + 1))
						;;
					*)
						_rtab="$_next_table"
						_used_tables="${_used_tables}${_rtab} "
						_next_table=$((_next_table + 1))
						break
						;;
				esac
			done
		fi

		# Allocate slot (1..50) and fwmark
		_slot="$_next_slot"
		_next_slot=$((_next_slot + 1))

		_need_auto_mark=0
		if [ -z "$_fwm" ] || ! is_valid_hex32 "$_fwm" || ! hex_within_mask "$_fwm" "$OPENSPLIT_MARK_MASK"; then
			_need_auto_mark=1
		else
			_fdec="$(hex_to_dec "$_fwm")"
			if [ "$_fdec" = "0" ] || [ "$_fdec" = "$_direct_dec" ]; then
				_need_auto_mark=1
			else
				_fwm="$(dec_to_hex32 "$_fdec")"
			fi
		fi

		if [ "$_need_auto_mark" = "1" ]; then
			_s=1
			while [ "$_s" -le 50 ]; do
				_cand_dec=$((_s * 65536))
				_cand_hex="$(dec_to_hex32 "$_cand_dec")"
				if hex_within_mask "$_cand_hex" "$OPENSPLIT_MARK_MASK"; then
					case "$_used_marks" in
						*" ${_cand_dec} "*) ;;
						*)
							_fwm="$_cand_hex"
							_used_marks="${_used_marks}${_cand_dec} "
							break
							;;
					esac
				fi
				_s=$((_s + 1))
			done
		fi

		# Normalize optional per-gateway DNS server (empty or 'auto' uses gateway IP:53)
		_dns_srv=""
		case "$_dns_raw" in
			""|auto|AUTO)
				_dns_srv=""
				;;
			*)
				_dns_srv="$(normalize_dns_server "$_dns_raw" "$_dev" 2>/dev/null || true)"
				if [ -z "$_dns_srv" ]; then
					log_warn "Gateway $_gw has invalid dns_server '$_dns_raw'; falling back to auto"
				fi
				;;
		esac

		# Store per-gateway variables dynamically (GW_<id>_* are safe because _gw matches ^[a-z][a-z0-9_]{0,23}$)
		eval "GW_${_gw}_NAME=\$_name"
		eval "GW_${_gw}_ENABLED=\$_enabled"
		eval "GW_${_gw}_IPV4=\$_ipv4"
		eval "GW_${_gw}_IPV6=\$_ipv6"
		eval "GW_${_gw}_IPV6_AUTO=\$_ipv6_auto"
		eval "GW_${_gw}_MAC=\$_mac"
		eval "GW_${_gw}_IFACE=\$_iface"
		eval "GW_${_gw}_IFACE_DEV=\$_dev"
		eval "GW_${_gw}_TOPOLOGY=\$_topo"
		eval "GW_${_gw}_RT_TABLE=\$_rtab"
		eval "GW_${_gw}_FWMARK=\$_fwm"
		eval "GW_${_gw}_SLOT=\$_slot"
		eval "GW_${_gw}_PRIORITY=\$_prio"
		eval "GW_${_gw}_FALLBACK=\$_fb"
		eval "GW_${_gw}_CHECK_TYPE=\$_ctype"
		eval "GW_${_gw}_CHECK_TARGET_V4=\$_ct4"
		eval "GW_${_gw}_CHECK_TARGET_V6=\$_ct6"
		eval "GW_${_gw}_CHECK_INTERVAL=\$_cint"
		eval "GW_${_gw}_FAIL_THRESHOLD=\$_fthr"
		eval "GW_${_gw}_RECOVER_THRESHOLD=\$_rthr"
		eval "GW_${_gw}_CHECK_TIMEOUT=\$_cto"
		eval "GW_${_gw}_IPV6_FAILOVER_INDEP=\$_v6ind"
		eval "GW_${_gw}_DNS_SERVER=\$_dns_srv"

		if [ "$_enabled" = "1" ]; then
			_prio_list="${_prio_list}$(printf '%06d %04d %s\n' "$_prio" "$_order" "$_gw")
"
			if [ "$_topo" = "single-arm" ] && [ -n "$_dev" ]; then
				case " $SINGLE_ARM_DEVS " in
					*" $_dev "*) ;;
					*) SINGLE_ARM_DEVS="${SINGLE_ARM_DEVS}${SINGLE_ARM_DEVS:+ }${_dev}" ;;
				esac
			fi
		fi
	done

	# Sort enabled gateways by ascending priority (tie-breaker: UCI order) and assign ip rule prefs 900..999
	_rank=0
	if [ -n "$_prio_list" ]; then
		_sorted="$(printf '%s' "$_prio_list" | sort -k1,1n -k2,2n | awk '{print $3}')"
		for _gw in $_sorted; do
			GW_ENABLED_IDS="${GW_ENABLED_IDS}${GW_ENABLED_IDS:+ }${_gw}"
			_rprio=$((900 + _rank))
			if [ "$_rprio" -gt 999 ]; then
				_rprio=999
			fi
			eval "GW_${_gw}_RULE_PRIO=\$_rprio"
			_rank=$((_rank + 1))
		done
	fi
	OPENSPLIT_GATEWAYS_LOADED=1
}

# Reuse already-loaded gateway metadata in the current shell process when available
route_ensure_gateways_loaded() {
	if [ "${OPENSPLIT_GATEWAYS_LOADED:-0}" = "1" ]; then
		return 0
	fi
	route_load_gateways "$@"
}

# Helper to read a gateway variable cleanly: gw_var <gw_id> <FIELD>
gw_var() {
	eval "printf '%s\n' \"\${GW_${1}_${2}:-}\""
}

# Persist runtime gateway allocation metadata to $OPENSPLIT_STATE_DIR/runtime.env
route_write_runtime_env() {
	ensure_dir "$OPENSPLIT_STATE_DIR"
	{
		printf '# Auto-generated by OpenSplit route.sh\n'
		printf 'OPENSPLIT_MARK_MASK=%s\n' "$OPENSPLIT_MARK_MASK"
		printf 'OPENSPLIT_CLEAR_MASK=%s\n' "$OPENSPLIT_CLEAR_MASK"
		printf 'OPENSPLIT_DIRECT_MARK=%s\n' "$OPENSPLIT_DIRECT_MARK"
		printf 'OPENSPLIT_LAN_DEVS="%s"\n' "$OPENSPLIT_LAN_DEVS"
		printf 'SINGLE_ARM_DEVS="%s"\n' "$SINGLE_ARM_DEVS"
		printf 'GW_IDS="%s"\n' "$GW_IDS"
		printf 'GW_ENABLED_IDS="%s"\n' "$GW_ENABLED_IDS"
		for _gw in $GW_IDS; do
			printf 'GW_%s_ENABLED="%s"\n' "$_gw" "$(gw_var "$_gw" ENABLED)"
			printf 'GW_%s_IFACE_DEV="%s"\n' "$_gw" "$(gw_var "$_gw" IFACE_DEV)"
			printf 'GW_%s_TOPOLOGY="%s"\n' "$_gw" "$(gw_var "$_gw" TOPOLOGY)"
			printf 'GW_%s_IPV4="%s"\n' "$_gw" "$(gw_var "$_gw" IPV4)"
			printf 'GW_%s_IPV6="%s"\n' "$_gw" "$(gw_var "$_gw" IPV6)"
			printf 'GW_%s_IPV6_AUTO="%s"\n' "$_gw" "$(gw_var "$_gw" IPV6_AUTO)"
			printf 'GW_%s_MAC="%s"\n' "$_gw" "$(gw_var "$_gw" MAC)"
			printf 'GW_%s_RT_TABLE="%s"\n' "$_gw" "$(gw_var "$_gw" RT_TABLE)"
			printf 'GW_%s_FWMARK="%s"\n' "$_gw" "$(gw_var "$_gw" FWMARK)"
			printf 'GW_%s_SLOT="%s"\n' "$_gw" "$(gw_var "$_gw" SLOT)"
			printf 'GW_%s_PRIORITY="%s"\n' "$_gw" "$(gw_var "$_gw" PRIORITY)"
			printf 'GW_%s_RULE_PRIO="%s"\n' "$_gw" "$(gw_var "$_gw" RULE_PRIO)"
			printf 'GW_%s_FALLBACK="%s"\n' "$_gw" "$(gw_var "$_gw" FALLBACK)"
			printf 'GW_%s_DNS_SERVER="%s"\n' "$_gw" "$(gw_var "$_gw" DNS_SERVER)"
		done
	} | atomic_write_stdin "${OPENSPLIT_STATE_DIR}/runtime.env"
}

# ------------------------------------------------------------------------------
# Chained Fallback Resolution with Cycle Detection (ARCHITECTURE.md §3.2)
# ------------------------------------------------------------------------------

# Resolve effective active target ("<gw_id>" or "direct") for a gateway & family
route_resolve_effective_gateway() {
	_cur="$1"
	_fam="$2"
	_visited=" "

	while [ -n "$_cur" ] && [ "$_cur" != "direct" ]; do
		# Cycle check
		case "$_visited" in
			*" ${_cur} "*)
				log_warn "Detected fallback_gateway cycle involving '${_cur}'; falling back to direct"
				echo "direct"
				return 0
				;;
		esac
		_visited="${_visited}${_cur} "

		_en="$(gw_var "$_cur" ENABLED)"
		if [ "$_en" = "1" ]; then
			_ip=""
			if [ "$_fam" = "v4" ]; then
				_ip="$(gw_var "$_cur" IPV4)"
			else
				_ip="$(gw_var "$_cur" IPV6)"
			fi
			if [ -n "$_ip" ]; then
				_st="$(route_get_gw_status "$_cur" "$_fam")"
				if [ "$_st" = "up" ]; then
					printf '%s\n' "$_cur"
					return 0
				fi
			fi
		fi

		_next="$(gw_var "$_cur" FALLBACK)"
		if [ -z "$_next" ] || [ "$_next" = "direct" ]; then
			echo "direct"
			return 0
		fi
		_cur="$_next"
	done

	echo "direct"
	return 0
}

# ------------------------------------------------------------------------------
# ip route & ip rule Execution Helpers
# ------------------------------------------------------------------------------

_run_ip() {
	if [ "$OPENSPLIT_DRY_RUN" = "1" ]; then
		log_debug "[dry-run] ip $*"
		return 0
	fi
	ip "$@"
}

_install_gw_default_route() {
	_gw="$1"
	_fam="$2"
	_rtab="$(gw_var "$_gw" RT_TABLE)"
	_dev="$(gw_var "$_gw" IFACE_DEV)"

	if [ "$_fam" = "v4" ]; then
		_ip="$(gw_var "$_gw" IPV4)"
		[ -n "$_ip" ] || return 0
		if [ -n "$_dev" ]; then
			if ! _run_ip -4 route replace default via "$_ip" dev "$_dev" table "$_rtab" 2>/dev/null; then
				_run_ip -4 route replace default via "$_ip" dev "$_dev" table "$_rtab" onlink 2>/dev/null || {
					log_error "Failed to install IPv4 default route via $_ip dev $_dev table $_rtab"
					return 1
				}
			fi
		else
			_run_ip -4 route replace default via "$_ip" table "$_rtab" 2>/dev/null || {
				log_error "Failed to install IPv4 default route via $_ip table $_rtab"
				return 1
			}
		fi
	else
		_ip="$(gw_var "$_gw" IPV6)"
		[ -n "$_ip" ] || return 0
		if [ -n "$_dev" ]; then
			_run_ip -6 route replace default via "$_ip" dev "$_dev" table "$_rtab" 2>/dev/null || {
				log_error "Failed to install IPv6 default route via $_ip dev $_dev table $_rtab"
				return 1
			}
		else
			if is_ipv6_link_local "$_ip"; then
				log_error "Cannot install link-local IPv6 route $_ip without dev for gateway $_gw"
				return 1
			fi
			_run_ip -6 route replace default via "$_ip" table "$_rtab" 2>/dev/null || {
				log_error "Failed to install IPv6 default route via $_ip table $_rtab"
				return 1
			}
		fi
	fi
	return 0
}

# Enable policy routing for a single gateway & family (used on start and failback)
route_enable_gateway_family() {
	_gw="$1"
	_fam="$2"
	_rtab="$(gw_var "$_gw" RT_TABLE)"
	_fwm="$(gw_var "$_gw" FWMARK)"
	_rprio="$(gw_var "$_gw" RULE_PRIO)"
	[ -n "$_rprio" ] || _rprio=950

	_ip_flag="-4"
	_gw_ip="$(gw_var "$_gw" IPV4)"
	if [ "$_fam" = "v6" ]; then
		_ip_flag="-6"
		_gw_ip="$(gw_var "$_gw" IPV6)"
	fi
	[ -n "$_gw_ip" ] || return 0

	# Install default route FIRST before adding ip rule (prevents blackhole)
	_install_gw_default_route "$_gw" "$_fam" || return 1

	# Remove any stale duplicate rule first, then add cleanly
	_run_ip "$_ip_flag" rule del fwmark "${_fwm}/${OPENSPLIT_MARK_MASK}" lookup "$_rtab" 2>/dev/null || true
	_run_ip "$_ip_flag" rule add fwmark "${_fwm}/${OPENSPLIT_MARK_MASK}" lookup "$_rtab" pref "$_rprio" 2>/dev/null || {
		log_error "Failed to add ip ${_ip_flag} rule fwmark ${_fwm}/${OPENSPLIT_MARK_MASK} lookup ${_rtab} pref ${_rprio}"
		return 1
	}

	# Install optional external DNS server policy route (pref 850..898, iif lo)
	_install_gw_dns_rule "$_gw" "$_fam" || true
	if [ "$_fam" = "v4" ]; then
		route_sync_fakeip_rule || true
	fi
	return 0
}

# Disable LAN PBR ip rule for a single gateway & family (used on failover).
# Keeps the routing table & watchdog probe rule (800..849) intact so recovery probes work!
route_disable_gateway_family() {
	_gw="$1"
	_fam="$2"
	_rtab="$(gw_var "$_gw" RT_TABLE)"
	_fwm="$(gw_var "$_gw" FWMARK)"

	_ip_flag="-4"
	[ "$_fam" = "v6" ] && _ip_flag="-6"

	_run_ip "$_ip_flag" rule del fwmark "${_fwm}/${OPENSPLIT_MARK_MASK}" lookup "$_rtab" 2>/dev/null || true
	_remove_gw_dns_rule "$_gw" "$_fam" || true
	if [ "$_fam" = "v4" ]; then
		route_sync_fakeip_rule || true
	fi
	return 0
}

# Compatibility aliases for watchdog.sh
route_gw_enable() {
	route_enable_gateway_family "$@"
}

route_gw_disable() {
	route_disable_gateway_family "$@"
}

# Install watchdog external probe rule (pref 800..849, iif lo to <probe_ip> lookup <rt_table>)
_install_gw_probe_rule() {
	_gw="$1"
	_fam="$2"
	_rtab="$(gw_var "$_gw" RT_TABLE)"
	_slot="$(gw_var "$_gw" SLOT)"
	_ctype="$(gw_var "$_gw" CHECK_TYPE)"
	_pref=$((800 + _slot - 1))
	if [ "$_pref" -gt 849 ]; then
		_pref=849
	fi

	if [ "$_fam" = "v4" ]; then
		_gw_ip="$(gw_var "$_gw" IPV4)"
		_target="$(gw_var "$_gw" CHECK_TARGET_V4)"
		_flag="-4"
	else
		_gw_ip="$(gw_var "$_gw" IPV6)"
		_target="$(gw_var "$_gw" CHECK_TARGET_V6)"
		_flag="-6"
	fi

	[ -n "$_gw_ip" ] || return 0
	_probe_ip="$(route_extract_probe_ip "$_ctype" "$_target" "$_fam" "$_gw_ip")"
	[ -n "$_probe_ip" ] || return 0

	# Only needed when external probe IP differs from gateway's own directly-connected IP
	if [ "$_probe_ip" != "$_gw_ip" ]; then
		_run_ip "$_flag" rule del iif lo to "$_probe_ip" lookup "$_rtab" 2>/dev/null || true
		_run_ip "$_flag" rule add iif lo to "$_probe_ip" lookup "$_rtab" pref "$_pref" 2>/dev/null || \
			log_warn "Failed to install watchdog probe rule (${_flag} iif lo to ${_probe_ip} lookup ${_rtab} pref ${_pref})"
	fi
}

# Extract external DNS server IP for a gateway & family (returns empty if auto,
# invalid, loopback, or same IP as the directly-connected gateway next-hop).
route_extract_external_dns_ip() {
	_gw="$1"
	_fam="$2"
	_dns_srv="$(gw_var "$_gw" DNS_SERVER)"
	[ -n "$_dns_srv" ] || return 0

	_dns_ip="$(dns_server_extract_ip "$_dns_srv" "$(gw_var "$_gw" IFACE_DEV)" 2>/dev/null || true)"
	[ -n "$_dns_ip" ] || return 0

	_dns_fam="$(dns_server_family "$_dns_srv" "$(gw_var "$_gw" IFACE_DEV)" 2>/dev/null || true)"
	[ "$_dns_fam" = "$_fam" ] || return 0

	# Ignore loopback / unspecified
	case "$_dns_ip" in
		127.*|0.0.0.0|::|::1) return 0 ;;
	esac

	if [ "$_fam" = "v4" ]; then
		_gw_ip="$(gw_var "$_gw" IPV4)"
	else
		_gw_ip="$(gw_var "$_gw" IPV6)"
	fi
	[ -n "$_gw_ip" ] || return 0

	if [ "$_dns_ip" != "$_gw_ip" ]; then
		printf '%s\n' "$_dns_ip"
	fi
}

# Install router-originated DNS policy route (pref 850..898, iif lo to <dns_ip> lookup <rt_table>)
# Used when a gateway's dns_server points to an external DNS IP (e.g. 8.8.8.8) rather than gw.ipv4/v6.
_install_gw_dns_rule() {
	_gw="$1"
	_fam="$2"
	[ "${OPENSPLIT_DNS_SPLIT:-1}" = "1" ] || return 0

	_dns_ip="$(route_extract_external_dns_ip "$_gw" "$_fam")"
	[ -n "$_dns_ip" ] || return 0

	_rtab="$(gw_var "$_gw" RT_TABLE)"
	_slot="$(gw_var "$_gw" SLOT)"
	_pref=$((850 + _slot - 1))
	if [ "$_pref" -gt 898 ]; then
		_pref=898
	fi

	_flag="-4"
	[ "$_fam" = "v6" ] && _flag="-6"

	_run_ip "$_flag" rule del iif lo to "$_dns_ip" lookup "$_rtab" 2>/dev/null || true
	_run_ip "$_flag" rule add iif lo to "$_dns_ip" lookup "$_rtab" pref "$_pref" 2>/dev/null || \
		log_warn "Failed to install external DNS rule (${_flag} iif lo to ${_dns_ip} lookup ${_rtab} pref ${_pref})"
}

_remove_gw_dns_rule() {
	_gw="$1"
	_fam="$2"

	_dns_ip="$(route_extract_external_dns_ip "$_gw" "$_fam")"
	[ -n "$_dns_ip" ] || return 0

	_rtab="$(gw_var "$_gw" RT_TABLE)"
	_flag="-4"
	[ "$_fam" = "v6" ] && _flag="-6"

	_run_ip "$_flag" rule del iif lo to "$_dns_ip" lookup "$_rtab" 2>/dev/null || true
}

# Select the primary enabled IPv4 gateway responsible for Fake-IP (198.18.0.0/15) traffic.
# Order: default_policy gateway > highest-priority domain/geosite gateway rule > first enabled IPv4 gateway.
route_find_primary_v4_gateway() {
	if [ "${OPENSPLIT_DEFAULT_POLICY:-direct}" != "direct" ] \
		&& [ "$(gw_var "$OPENSPLIT_DEFAULT_POLICY" ENABLED)" = "1" ] \
		&& [ -n "$(gw_var "$OPENSPLIT_DEFAULT_POLICY" IPV4)" ]; then
		printf '%s\n' "$OPENSPLIT_DEFAULT_POLICY"
		return 0
	fi

	_idx=0
	_sorted_rules="$(
		for _r in $(uci_list_sections opensplit rule); do
			_idx=$((_idx + 1))
			_en="$(uci_get_bool opensplit "$_r" enabled 1)"
			[ "$_en" = "1" ] || continue
			_p="$(uci_get_option opensplit "$_r" priority 100)"
			is_valid_uint "$_p" || _p=100
			printf '%06d %04d %s\n' "$_p" "$_idx" "$_r"
		done | sort -k1,1n -k2,2n | awk '{print $3}'
	)"

	for _r in $_sorted_rules; do
		_act="$(uci_get_option opensplit "$_r" action gateway)"
		[ "$_act" = "gateway" ] || continue
		_gs="$(uci_get_list opensplit "$_r" geosite)"
		_dm="$(uci_get_list opensplit "$_r" domain)"
		if [ -z "$_gs" ] && [ -z "$_dm" ]; then
			continue
		fi
		_rgw="$(uci_get_option opensplit "$_r" gateway "")"
		if [ -n "$_rgw" ] && [ "$(gw_var "$_rgw" ENABLED)" = "1" ] && [ -n "$(gw_var "$_rgw" IPV4)" ]; then
			printf '%s\n' "$_rgw"
			return 0
		fi
	done

	for _gw in ${GW_ENABLED_IDS:-}; do
		if [ -n "$(gw_var "$_gw" IPV4)" ]; then
			printf '%s\n' "$_gw"
			return 0
		fi
	done
	return 0
}

# Sync router-local Fake-IP (RFC 2544 198.18.0.0/15) policy rule at pref 899.
# When a Fake-IP bypass gateway serves dnsmasq split-DNS, router-originated tools
# (opensplit update-geo, opkg/apk, curl) receive 198.18.x.x from local dnsmasq;
# routing iif lo to 198.18.0.0/15 via the active gateway table avoids WAN blackholes
# and selects the router's LAN IP as source address.
route_sync_fakeip_rule() {
	_run_ip -4 rule del pref 899 2>/dev/null || true

	_fgw="$(route_find_primary_v4_gateway)"
	[ -n "$_fgw" ] || return 0

	_eff_gw="$(route_resolve_effective_gateway "$_fgw" v4)"
	if [ -z "$_eff_gw" ] || [ "$_eff_gw" = "direct" ]; then
		return 0
	fi

	_eff_rtab="$(gw_var "$_eff_gw" RT_TABLE)"
	[ -n "$_eff_rtab" ] || return 0

	_run_ip -4 rule add iif lo to 198.18.0.0/15 lookup "$_eff_rtab" pref 899 2>/dev/null || \
		log_warn "Failed to install router-local Fake-IP rule (-4 iif lo to 198.18.0.0/15 lookup ${_eff_rtab} pref 899)"
	return 0
}

# Clean all OpenSplit-owned ip rules in prefs 800..899 (probes & external DNS) and 900..999 (LAN PBR)
route_clean_rules() {
	for _flag in -4 -6; do
		_prefs="$(ip "$_flag" rule show 2>/dev/null | awk -F: '
			{
				p = $1 + 0
				if ((p >= 800 && p <= 899) || (p >= 900 && p <= 999)) {
					print p
				}
			}' | sort -u)"
		for _p in $_prefs; do
			# Delete all rules matching this OpenSplit pref (loop in case of duplicates)
			_guard=0
			while [ "$_guard" -lt 10 ]; do
				if [ "$OPENSPLIT_DRY_RUN" = "1" ]; then
					log_debug "[dry-run] ip ${_flag} rule del pref ${_p}"
					break
				fi
				ip "$_flag" rule del pref "$_p" 2>/dev/null || break
				_guard=$((_guard + 1))
			done
		done
	done
}

# Full routing setup for all enabled gateways
route_setup_all() {
	route_load_gateways 1
	route_clean_rules

	for _gw in $GW_ENABLED_IDS; do
		_v4="$(gw_var "$_gw" IPV4)"
		_v6="$(gw_var "$_gw" IPV6)"

		if [ -n "$_v4" ]; then
			_install_gw_default_route "$_gw" v4 || true
			_install_gw_probe_rule "$_gw" v4 || true
			if [ "$(route_get_gw_status "$_gw" v4)" = "up" ]; then
				route_enable_gateway_family "$_gw" v4 || true
			fi
		fi

		if [ -n "$_v6" ]; then
			_install_gw_default_route "$_gw" v6 || true
			_install_gw_probe_rule "$_gw" v6 || true
			if [ "$(route_get_gw_status "$_gw" v6)" = "up" ]; then
				route_enable_gateway_family "$_gw" v6 || true
			fi
		fi
	done

	route_sync_fakeip_rule || true
	route_write_runtime_env
	return 0
}

# Verify and recover gateway default routes (called from iface hotplug).
# Sets ROUTE_AUTO_V6_CHANGED=1 if any ipv6='auto' gateway resolved a new IPv6 address.
route_verify_routes() {
	ROUTE_AUTO_V6_CHANGED=0
	route_load_gateways 1
	for _gw in $GW_ENABLED_IDS; do
		_v4="$(gw_var "$_gw" IPV4)"
		_v6="$(gw_var "$_gw" IPV6)"
		_v6_auto="$(gw_var "$_gw" IPV6_AUTO)"
		if [ -n "$_v4" ]; then
			_install_gw_default_route "$_gw" v4 || true
		fi
		if [ -n "$_v6" ]; then
			_install_gw_default_route "$_gw" v6 || true
			if [ "$_v6_auto" = "1" ]; then
				_prev_v6="$(route_get_applied_gw_ipv6 "$_gw")"
				if [ "$_prev_v6" != "$_v6" ]; then
					log_info "Gateway '${_gw}' auto-resolved IPv6 updated on route verify: '${_prev_v6:-none}' -> '${_v6}'"
					_install_gw_probe_rule "$_gw" v6 || true
					if [ "$(route_get_gw_status "$_gw" v6)" = "up" ]; then
						route_enable_gateway_family "$_gw" v6 || true
					fi
					ROUTE_AUTO_V6_CHANGED=1
				fi
			fi
		fi
	done
	if [ "$ROUTE_AUTO_V6_CHANGED" = "1" ]; then
		route_write_runtime_env
	fi
	return 0
}

# Clean up all OpenSplit ip rules and gateway routing tables
route_teardown_all() {
	route_load_gateways
	route_clean_rules

	_tables=""
	for _gw in $GW_IDS; do
		_rtab="$(gw_var "$_gw" RT_TABLE)"
		[ -n "$_rtab" ] && _tables="${_tables} ${_rtab}"
	done

	# Also collect any tables from previous runtime.env in case config changed
	if [ -r "${OPENSPLIT_STATE_DIR}/runtime.env" ]; then
		_prev_tabs="$(awk -F= '/_RT_TABLE=/{ gsub(/"/, "", $2); if ($2 ~ /^[0-9]+$/) print $2 }' "${OPENSPLIT_STATE_DIR}/runtime.env" 2>/dev/null || true)"
		_tables="${_tables} ${_prev_tabs}"
	fi

	_seen=" "
	for _t in $_tables; do
		_is_forbidden_rt_table "$_t" && continue
		case "$_seen" in
			*" ${_t} "*) continue ;;
		esac
		_seen="${_seen}${_t} "
		_run_ip -4 route flush table "$_t" 2>/dev/null || true
		_run_ip -6 route flush table "$_t" 2>/dev/null || true
	done
	return 0
}

# ------------------------------------------------------------------------------
# Dynamic LAN IPv6 PD Prefix Collector (ARCHITECTURE.md §5.3)
# ------------------------------------------------------------------------------

# Normalize an IPv6 CIDR (zeroing host bits) so nftables interval sets accept it.
_normalize_ipv6_cidr() {
	_cidr="$1"
	awk -v cidr="$_cidr" 'BEGIN {
		n = split(cidr, p, "/")
		if (n != 2) exit 1
		addr = tolower(p[1])
		plen = p[2] + 0
		if (plen < 1 || plen > 128) exit 1

		# Expand :: into 8 16-bit groups
		pos = index(addr, "::")
		if (pos > 0) {
			left = substr(addr, 1, pos - 1)
			right = substr(addr, pos + 2)
			nl = (left != "") ? split(left, gl, ":") : 0
			nr = (right != "") ? split(right, gr, ":") : 0
			nz = 8 - nl - nr
			if (nz < 1) exit 1
			idx = 1
			for (i = 1; i <= nl; i++) g[idx++] = gl[i]
			for (i = 1; i <= nz; i++) g[idx++] = "0"
			for (i = 1; i <= nr; i++) g[idx++] = gr[i]
		} else {
			if (split(addr, g, ":") != 8) exit 1
		}

		# Convert hex groups to integers and apply prefix mask
		rem = plen
		for (i = 1; i <= 8; i++) {
			h = g[i]
			v = 0
			for (j = 1; j <= length(h); j++) {
				c = substr(h, j, 1)
				d = index("0123456789abcdef", c) - 1
				if (d < 0) exit 1
				v = v * 16 + d
			}
			if (rem >= 16) {
				masked[i] = v
				rem -= 16
			} else if (rem > 0) {
				shift = 16 - rem
				div = 1
				for (k = 0; k < shift; k++) div *= 2
				masked[i] = int(v / div) * div
				rem = 0
			} else {
				masked[i] = 0
			}
		}

		# Find longest run of zeroes for canonical :: compression
		best_start = 0; best_len = 0
		cur_start = 0; cur_len = 0
		for (i = 1; i <= 8; i++) {
			if (masked[i] == 0) {
				if (cur_len == 0) cur_start = i
				cur_len++
				if (cur_len > best_len) {
					best_start = cur_start
					best_len = cur_len
				}
			} else {
				cur_len = 0
			}
		}

		out = ""
		if (best_len >= 2) {
			for (i = 1; i <= 8; i++) {
				if (i == best_start) {
					out = out "::"
					i += best_len - 1
				} else {
					if (out != "" && substr(out, length(out), 1) != ":") out = out ":"
					out = out sprintf("%x", masked[i])
				}
			}
		} else {
			for (i = 1; i <= 8; i++) {
				if (i > 1) out = out ":"
				out = out sprintf("%x", masked[i])
			}
		}
		printf "%s/%d\n", out, plen
	}'
}

# Collect current LAN IPv6 global/delegated prefixes (one per line, deduplicated)
route_collect_lan_ipv6_prefixes() {
	_raw_lans="$(uci_get_list opensplit main lan_ifaces)"
	[ -n "$_raw_lans" ] || _raw_lans="br-lan"

	_candidates=""

	# 1. Try ubus network.interface.<iface> status (also check 'lan' when br-lan is used)
	if command -v ubus >/dev/null 2>&1; then
		_ubus_ifaces=""
		for _lif in $_raw_lans; do
			_ubus_ifaces="${_ubus_ifaces} ${_lif}"
			if [ "$_lif" = "br-lan" ]; then
				_ubus_ifaces="${_ubus_ifaces} lan"
			fi
		done

		_seen_u=" "
		for _uif in $_ubus_ifaces; do
			case "$_seen_u" in
				*" ${_uif} "*) continue ;;
			esac
			_seen_u="${_seen_u}${_uif} "

			_json="$(ubus call "network.interface.${_uif}" status 2>/dev/null || true)"
			[ -n "$_json" ] || continue

			# Extract address+mask pairs inside ipv6-prefix-assignment and ipv6-address arrays
			_extracted="$(printf '%s\n' "$_json" | awk '
				/"ipv6-prefix-assignment"[ \t]*:/ { in_blk = 1 }
				/"ipv6-address"[ \t]*:/           { in_blk = 1 }
				in_blk && /\]/                    { in_blk = 0; addr = "" }
				in_blk && /"address"[ \t]*:/ {
					s = $0
					sub(/.*"address"[ \t]*:[ \t]*"/, "", s)
					sub(/".*/, "", s)
					addr = s
				}
				in_blk && /"mask"[ \t]*:/ {
					s = $0
					sub(/.*"mask"[ \t]*:[ \t]*/, "", s)
					sub(/[^0-9].*/, "", s)
					if (addr != "" && s != "") {
						print addr "/" s
						addr = ""
					}
				}
			')"
			if [ -n "$_extracted" ]; then
				_candidates="${_candidates}
${_extracted}"
			fi
		done
	fi

	# 2. Supplement/fallback via `ip -6 addr show dev <dev> scope global`
	if command -v ip >/dev/null 2>&1; then
		for _lif in $_raw_lans; do
			_dev="$(resolve_iface_dev "$_lif")"
			[ -n "$_dev" ] || continue
			_ip6_out="$(ip -6 addr show dev "$_dev" scope global 2>/dev/null | awk '
				$1 == "inet6" && $2 ~ /\// { print $2 }
			' || true)"
			if [ -n "$_ip6_out" ]; then
				_candidates="${_candidates}
${_ip6_out}"
			fi
		done
	fi

	# Normalize, filter out link-local/loopback/ULA-already-in-fc00::/7, deduplicate
	printf '%s\n' "$_candidates" | while IFS= read -r _c; do
		[ -n "$_c" ] || continue
		is_valid_ipv6_cidr "$_c" || continue
		_norm="$(_normalize_ipv6_cidr "$_c" 2>/dev/null || true)"
		[ -n "$_norm" ] || continue
		# Skip prefixes already covered by static local_v6 (fe80::/10, fc00::/7, ::1)
		case "$_norm" in
			fe8*|fe9*|fea*|feb*|fc*|fd*|::/*|::1/*|ff*)
				continue
				;;
		esac
		printf '%s\n' "$_norm"
	done | sort -u
}
