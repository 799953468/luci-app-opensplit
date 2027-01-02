#!/bin/sh
# OpenSplit nftables generator & atomic applier (`table inet opensplit` ONLY)
# (POSIX sh / BusyBox ash compatible).
#
# Strict Isolation Invariants (docs/ARCHITECTURE.md §5 & docs/NSS_GUIDE.md §3.1):
# - Operates EXCLUSIVELY inside `table inet opensplit`.
# - NEVER edits `table inet fw4`, NEVER touches `flowtable ft`, NEVER runs `nft flush ruleset`.
# - Restores `meta mark` from `ct mark` using constant RHS (Linux 5.15/6.6/6.18+ compatible)
#   so `openwrt-ppe-nss` `nft_flow_route()` never leaks proxy flows to WAN.
# - Failover/failback atomically replaces ONLY `mark_gw_*` and `restore_marks` chains,
#   never flushing large GeoIP or dynamic GeoSite sets!

if [ "${_OPENSPLIT_NFT_LOADED:-0}" = "1" ] && [ "${OPENSPLIT_RELOAD_NFT:-0}" != "1" ]; then
	return 0 2>/dev/null || exit 0
fi
_OPENSPLIT_NFT_LOADED=1

. "${OPENSPLIT_LIB_DIR:-/usr/lib/opensplit}/common.sh"
. "${OPENSPLIT_LIB_DIR:-/usr/lib/opensplit}/route.sh"

# ------------------------------------------------------------------------------
# Naming & Formatting Helpers
# ------------------------------------------------------------------------------

# Canonical gateway action chain name:
#   gw_main   -> mark_gw_main   (matches docs/ARCHITECTURE.md §5.1 & §5.2)
#   gw_backup -> mark_gw_backup
#   hk        -> mark_gw_hk
nft_gw_chain_name() {
	case "$1" in
		gw_*) printf 'mark_%s\n' "$1" ;;
		*)    printf 'mark_gw_%s\n' "$1" ;;
	esac
}

# Canonical gateway named counter name (persistent across failover chain flushes):
#   gw_main   -> cnt_gw_main
#   gw_backup -> cnt_gw_backup
#   hk        -> cnt_gw_hk
nft_gw_counter_name() {
	case "$1" in
		gw_*) printf 'cnt_%s\n' "$1" ;;
		*)    printf 'cnt_gw_%s\n' "$1" ;;
	esac
}

# Format newline-separated tokens into comma-separated nft elements (quoted if $2=1)
_nft_join_elements() {
	_quote="${1:-0}"
	awk -v q="$_quote" '
	{
		gsub(/^[ \t\r]+|[ \t\r]+$/, "")
		if ($0 == "") next
		if (n > 0) printf ", "
		if (q == 1) printf "\"%s\"", $0
		else printf "%s", $0
		n++
	}'
}

# Format a GeoIP CIDR file into comma-separated elements (wrapping lines cleanly)
_nft_emit_geoip_elements() {
	_file="$1"
	if [ ! -r "$_file" ] || [ ! -s "$_file" ]; then
		return 0
	fi
	awk '
	BEGIN { count = 0 }
	{
		gsub(/\r/, "")
		gsub(/^[ \t]+|[ \t]+$/, "")
		if ($0 == "" || substr($0, 1, 1) == "#") next
		if (count == 0) {
			printf "        elements = {\n            %s", $0
		} else if (count % 8 == 0) {
			printf ",\n            %s", $0
		} else {
			printf ", %s", $0
		}
		count++
	}
	END {
		if (count > 0) {
			printf "\n        }\n"
		}
	}' "$_file"
}

# Emit the body rules for a single gateway's mark_gw_* chain
_nft_emit_gw_chain_rules() {
	_gw="$1"
	_indent="$2"
	_prefix="$3"

	# IPv4
	_eff4="$(route_resolve_effective_gateway "$_gw" v4)"
	if [ "$_eff4" = "direct" ]; then
		printf '%s%smeta nfproto ipv4 jump action_direct\n' "$_indent" "$_prefix"
	else
		_m4="$(gw_var "$_eff4" FWMARK)"
		_c4="$(nft_gw_counter_name "$_eff4")"
		# Separate ct mark update from meta mark + accept: in single-arm asymmetric
		# routing, packets can arrive with ct state invalid (ct == NULL), where reading
		# 'ct mark' triggers NFT_BREAK and would otherwise abort before accept.
		printf '%s%smeta nfproto ipv4 ct state != invalid ct mark set (ct mark & %s) | %s\n' \
			"$_indent" "$_prefix" "$OPENSPLIT_CLEAR_MASK" "$_m4"
		printf '%s%smeta nfproto ipv4 meta mark set (meta mark & %s) | %s counter name "%s" accept\n' \
			"$_indent" "$_prefix" "$OPENSPLIT_CLEAR_MASK" "$_m4" "$_c4"
	fi

	# IPv6
	_eff6="$(route_resolve_effective_gateway "$_gw" v6)"
	if [ "$_eff6" = "direct" ]; then
		printf '%s%smeta nfproto ipv6 jump action_direct\n' "$_indent" "$_prefix"
	else
		_m6="$(gw_var "$_eff6" FWMARK)"
		_c6="$(nft_gw_counter_name "$_eff6")"
		printf '%s%smeta nfproto ipv6 ct state != invalid ct mark set (ct mark & %s) | %s\n' \
			"$_indent" "$_prefix" "$OPENSPLIT_CLEAR_MASK" "$_m6"
		printf '%s%smeta nfproto ipv6 meta mark set (meta mark & %s) | %s counter name "%s" accept\n' \
			"$_indent" "$_prefix" "$OPENSPLIT_CLEAR_MASK" "$_m6" "$_c6"
	fi
}

# Emit the body rules for restore_marks chain (constant RHS for Linux 5.15/6.6/6.18+)
_nft_emit_restore_marks_rules() {
	_indent="$1"
	_prefix="$2"

	for _gw in $GW_ENABLED_IDS; do
		_gw_mark="$(gw_var "$_gw" FWMARK)"
		_gw_cnt="$(nft_gw_counter_name "$_gw")"
		_v4="$(gw_var "$_gw" IPV4)"
		_v6="$(gw_var "$_gw" IPV6)"

		if [ -n "$_v4" ]; then
			_eff4="$(route_resolve_effective_gateway "$_gw" v4)"
			if [ "$_eff4" = "$_gw" ]; then
				printf '%s%smeta nfproto ipv4 ct mark & %s == %s meta mark set (meta mark & %s) | %s counter name "%s" accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$_gw_mark" "$_gw_cnt"
			elif [ "$_eff4" = "direct" ]; then
				printf '%s%smeta nfproto ipv4 ct mark & %s == %s ct mark set (ct mark & %s) | %s counter name "cnt_direct" accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$OPENSPLIT_DIRECT_MARK"
			else
				_em4="$(gw_var "$_eff4" FWMARK)"
				_ec4="$(nft_gw_counter_name "$_eff4")"
				printf '%s%smeta nfproto ipv4 ct mark & %s == %s meta mark set (meta mark & %s) | %s ct mark set (ct mark & %s) | %s counter name "%s" accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$_em4" "$OPENSPLIT_CLEAR_MASK" "$_em4" "$_ec4"
			fi
		fi

		if [ -n "$_v6" ]; then
			_eff6="$(route_resolve_effective_gateway "$_gw" v6)"
			if [ "$_eff6" = "$_gw" ]; then
				printf '%s%smeta nfproto ipv6 ct mark & %s == %s meta mark set (meta mark & %s) | %s counter name "%s" accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$_gw_mark" "$_gw_cnt"
			elif [ "$_eff6" = "direct" ]; then
				printf '%s%smeta nfproto ipv6 ct mark & %s == %s ct mark set (ct mark & %s) | %s counter name "cnt_direct" accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$OPENSPLIT_DIRECT_MARK"
			else
				_em6="$(gw_var "$_eff6" FWMARK)"
				_ec6="$(nft_gw_counter_name "$_eff6")"
				printf '%s%smeta nfproto ipv6 ct mark & %s == %s meta mark set (meta mark & %s) | %s ct mark set (ct mark & %s) | %s counter name "%s" accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$_em6" "$OPENSPLIT_CLEAR_MASK" "$_em6" "$_ec6"
			fi
		fi
	done
}

# Emit reply-direction (download) accounting rules for already-classified connections.
# Never sets meta mark on reply packets (return packets route to LAN via main table).
_nft_emit_count_reply_rules() {
	_indent="$1"
	_prefix="$2"

	printf '%s%sct mark & %s == 0x00000000 return\n' \
		"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK"
	printf '%s%sct mark & %s == %s counter name "cnt_direct" accept\n' \
		"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$OPENSPLIT_DIRECT_MARK"

	for _gw in $GW_ENABLED_IDS; do
		_gw_mark="$(gw_var "$_gw" FWMARK)"
		_gw_cnt="$(nft_gw_counter_name "$_gw")"
		printf '%s%sct mark & %s == %s counter name "%s" accept\n' \
			"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$_gw_cnt"
	done
}

# Build static + dynamic local_v6 elements string
_nft_local_v6_elements() {
	_base="::/128, ::1/128, 64:ff9b::/96, 100::/64, 2001:db8::/32, fc00::/7, fe80::/10, ff00::/8"
	_pds="$(route_collect_lan_ipv6_prefixes)"
	if [ -n "$_pds" ]; then
		_pd_str="$(printf '%s\n' "$_pds" | _nft_join_elements 0)"
		if [ -n "$_pd_str" ]; then
			printf '%s, %s\n' "$_base" "$_pd_str"
			return 0
		fi
	fi
	printf '%s\n' "$_base"
}

# Sort enabled rules by ascending priority (tie-breaker: UCI order)
_nft_sorted_enabled_rules() {
	_idx=0
	for _r in $(uci_list_sections opensplit rule); do
		_idx=$((_idx + 1))
		_en="$(uci_get_bool opensplit "$_r" enabled 1)"
		[ "$_en" = "1" ] || continue
		_p="$(uci_get_option opensplit "$_r" priority 100)"
		is_valid_uint "$_p" || _p=100
		printf '%06d %04d %s\n' "$_p" "$_idx" "$_r"
	done | sort -k1,1n -k2,2n | awk '{print $3}'
}

# Format proto & dst_port expression for a given family hint (any|v4|v6)
_nft_proto_port_expr() {
	_proto="$1"
	_ports_csv="$2"
	_fam="$3"
	_out=""

	case "$_proto" in
		tcp)
			_out="meta l4proto tcp"
			;;
		udp)
			_out="meta l4proto udp"
			;;
		tcpudp)
			_out="meta l4proto { tcp, udp }"
			;;
		icmp)
			case "$_fam" in
				v4) _out="meta l4proto icmp" ;;
				v6) _out="meta l4proto ipv6-icmp" ;;
				*)  _out="meta l4proto { icmp, ipv6-icmp }" ;;
			esac
			;;
		all|*)
			if [ -n "$_ports_csv" ]; then
				_out="meta l4proto { tcp, udp }"
			fi
			;;
	esac

	if [ -n "$_ports_csv" ] && [ "$_proto" != "icmp" ]; then
		_out="${_out}${_out:+ }th dport { ${_ports_csv} }"
	fi

	printf '%s' "$_out"
}

# ------------------------------------------------------------------------------
# Full Ruleset Generator (`table inet opensplit` ONLY)
# ------------------------------------------------------------------------------

nft_generate_ruleset() {
	route_load_gateways

	_gs_timeout="$(uci_get_option opensplit main geosite_timeout 6h)"
	is_valid_timeout "$_gs_timeout" || _gs_timeout="6h"

	# Collect anti-loop gateway sets
	_gw_macs=""
	_gw_v4s=""
	_gw_v6s=""
	for _gw in $GW_ENABLED_IDS; do
		_m="$(gw_var "$_gw" MAC)"
		_v4="$(gw_var "$_gw" IPV4)"
		_v6="$(gw_var "$_gw" IPV6)"
		[ -n "$_m" ] && _gw_macs="${_gw_macs}
${_m}"
		[ -n "$_v4" ] && _gw_v4s="${_gw_v4s}
${_v4}"
		[ -n "$_v6" ] && _gw_v6s="${_gw_v6s}
${_v6}"
	done

	# Collect enabled per-device policies (direct bypass or forced gateway)
	_enabled_devs=""
	_dir_macs=""
	_dir_v4s=""
	_dir_v6s=""
	_dir_suffixes=""
	for _dev_sec in $(uci_list_sections opensplit bypass_device); do
		_en="$(uci_get_bool opensplit "$_dev_sec" enabled 1)"
		[ "$_en" = "1" ] || continue

		_dev_act="$(uci_get_option opensplit "$_dev_sec" action direct)"
		if [ "$_dev_act" = "gateway" ]; then
			_dev_gw="$(uci_get_option opensplit "$_dev_sec" gateway "")"
			if [ -z "$_dev_gw" ] || [ "$(gw_var "$_dev_gw" ENABLED)" != "1" ]; then
				log_warn "Device '$_dev_sec' references disabled/unknown gateway '$_dev_gw'; skipping"
				continue
			fi
		fi

		_enabled_devs="${_enabled_devs}${_enabled_devs:+ }${_dev_sec}"

		if [ "$_dev_act" != "gateway" ]; then
			_dm="$(uci_get_option opensplit "$_dev_sec" mac "")"
			if [ -n "$_dm" ] && is_valid_mac "$_dm"; then
				_dir_macs="${_dir_macs}
$(normalize_mac "$_dm")"
			fi

			_d4="$(uci_get_option opensplit "$_dev_sec" ipv4 "")"
			if [ -n "$_d4" ] && is_valid_ipv4_cidr "$_d4"; then
				_dir_v4s="${_dir_v4s}
${_d4}"
			fi

			_d6="$(uci_get_option opensplit "$_dev_sec" ipv6 "")"
			if [ -n "$_d6" ] && is_valid_ipv6_cidr "$_d6"; then
				_dir_v6s="${_dir_v6s}
${_d6}"
			fi

			_dsuf="$(uci_get_option opensplit "$_dev_sec" ipv6_suffix "")"
			if [ -n "$_dsuf" ] && is_valid_ipv6_suffix "$_dsuf"; then
				_dir_suffixes="${_dir_suffixes}
${_dsuf}"
			fi
		fi
	done

	# Collect sorted enabled rules and unique GeoIP / GeoSite tags
	_rules="$(_nft_sorted_enabled_rules)"
	_geoip_tags=""
	_geosite_tags=""

	for _r in $_rules; do
		for _tag in $(uci_get_list opensplit "$_r" geoip); do
			_st="$(sanitize_tag "$_tag")"
			[ -n "$_st" ] || continue
			case " $_geoip_tags " in
				*" $_st "*) ;;
				*) _geoip_tags="${_geoip_tags}${_geoip_tags:+ }${_st}" ;;
			esac
		done
		for _tag in $(uci_get_list opensplit "$_r" geosite); do
			_st="$(sanitize_tag "$_tag")"
			[ -n "$_st" ] || continue
			case " $_geosite_tags " in
				*" $_st "*) ;;
				*) _geosite_tags="${_geosite_tags}${_geosite_tags:+ }${_st}" ;;
			esac
		done
	done

	_lan_elems="$(printf '%s\n' $OPENSPLIT_LAN_DEVS | _nft_join_elements 1)"
	_sa_elems=""
	if [ -n "$SINGLE_ARM_DEVS" ]; then
		_sa_elems="$(printf '%s\n' $SINGLE_ARM_DEVS | _nft_join_elements 1)"
	fi
	_gw_mac_elems="$(printf '%s\n' "$_gw_macs" | sort -u | _nft_join_elements 0)"
	_gw_v4_elems="$(printf '%s\n' "$_gw_v4s" | sort -u | _nft_join_elements 0)"
	_gw_v6_elems="$(printf '%s\n' "$_gw_v6s" | sort -u | _nft_join_elements 0)"
	_dir_mac_elems="$(printf '%s\n' "$_dir_macs" | sort -u | _nft_join_elements 0)"
	_dir_v4_elems="$(printf '%s\n' "$_dir_v4s" | sort -u | _nft_join_elements 0)"
	_dir_v6_elems="$(printf '%s\n' "$_dir_v6s" | sort -u | _nft_join_elements 0)"
	_local_v6_elems="$(_nft_local_v6_elements)"

	# --- Emit Atomic Ruleset ---
	cat <<EOF
# Auto-generated by OpenSplit v${OPENSPLIT_VERSION} - DO NOT EDIT
# Strict isolation: operates ONLY inside table inet opensplit (isolated from firewall4)
table inet opensplit
flush table inet opensplit

table inet opensplit {
    # --- Persistent Named Traffic Counters (survive failover chain flushes) ---
    counter cnt_direct { }
EOF
	for _gw in $GW_ENABLED_IDS; do
		printf '    counter %s { }\n' "$(nft_gw_counter_name "$_gw")"
	done
	for _r in $_rules; do
		printf '    counter cnt_rule_%s { }\n' "$(sanitize_tag "$_r")"
	done
	for _dev_sec in $_enabled_devs; do
		printf '    counter cnt_dev_%s { }\n' "$(sanitize_tag "$_dev_sec")"
	done
	cat <<EOF

    # --- Interface & Topology Sets ---
    set lan_ifaces {
        type ifname
        elements = { ${_lan_elems} }
    }
    set single_arm_ifaces {
        type ifname
EOF
	if [ -n "$_sa_elems" ]; then
		printf '        elements = { %s }\n' "$_sa_elems"
	fi
	cat <<EOF
    }

    # --- Anti-Loop Gateway Sets ---
    set bypass_gw_mac {
        type ether_addr
EOF
	[ -n "$_gw_mac_elems" ] && printf '        elements = { %s }\n' "$_gw_mac_elems"
	cat <<EOF
    }
    set bypass_gw_v4 {
        type ipv4_addr
EOF
	[ -n "$_gw_v4_elems" ] && printf '        elements = { %s }\n' "$_gw_v4_elems"
	cat <<EOF
    }
    set bypass_gw_v6 {
        type ipv6_addr
EOF
	[ -n "$_gw_v6_elems" ] && printf '        elements = { %s }\n' "$_gw_v6_elems"
	cat <<EOF
    }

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
        elements = { ${_local_v6_elems} }
    }

    # --- Per-Device Direct Bypass Sets ---
    set direct_macs {
        type ether_addr
EOF
	[ -n "$_dir_mac_elems" ] && printf '        elements = { %s }\n' "$_dir_mac_elems"
	cat <<EOF
    }
    set direct_src_v4 {
        type ipv4_addr
        flags interval
        auto-merge
EOF
	[ -n "$_dir_v4_elems" ] && printf '        elements = { %s }\n' "$_dir_v4_elems"
	cat <<EOF
    }
    set direct_src_v6 {
        type ipv6_addr
        flags interval
        auto-merge
EOF
	[ -n "$_dir_v6_elems" ] && printf '        elements = { %s }\n' "$_dir_v6_elems"
	printf '    }\n'

	# --- GeoIP Sets (flags interval; auto-merge) ---
	for _st in $_geoip_tags; do
		printf '\n    set geoip_%s_v4 {\n' "$_st"
		printf '        type ipv4_addr\n'
		printf '        flags interval\n'
		printf '        auto-merge\n'
		_nft_emit_geoip_elements "${OPENSPLIT_GEO_DIR}/geoip_${_st}.v4"
		printf '    }\n'

		printf '    set geoip_%s_v6 {\n' "$_st"
		printf '        type ipv6_addr\n'
		printf '        flags interval\n'
		printf '        auto-merge\n'
		_nft_emit_geoip_elements "${OPENSPLIT_GEO_DIR}/geoip_${_st}.v6"
		printf '    }\n'
	done

	# --- GeoSite Sets (flags timeout ONLY — NO interval flag!) ---
	for _st in $_geosite_tags; do
		printf '\n    set geosite_%s_v4 {\n' "$_st"
		printf '        type ipv4_addr\n'
		printf '        flags timeout\n'
		printf '        timeout %s\n' "$_gs_timeout"
		printf '        gc-interval 5m\n'
		printf '    }\n'

		printf '    set geosite_%s_v6 {\n' "$_st"
		printf '        type ipv6_addr\n'
		printf '        flags timeout\n'
		printf '        timeout %s\n' "$_gs_timeout"
		printf '        gc-interval 5m\n'
		printf '    }\n'
	done

	# --- Per-Rule Custom Sets (inline domains, src/dst CIDRs & MACs) ---
	for _r in $_rules; do
		_sr="$(sanitize_tag "$_r")"

		if [ -n "$(uci_get_list opensplit "$_r" domain)" ]; then
			printf '\n    set rule_%s_dom_v4 {\n' "$_sr"
			printf '        type ipv4_addr\n'
			printf '        flags timeout\n'
			printf '        timeout %s\n' "$_gs_timeout"
			printf '        gc-interval 5m\n'
			printf '    }\n'
			printf '    set rule_%s_dom_v6 {\n' "$_sr"
			printf '        type ipv6_addr\n'
			printf '        flags timeout\n'
			printf '        timeout %s\n' "$_gs_timeout"
			printf '        gc-interval 5m\n'
			printf '    }\n'
		fi

		_smacs="$(for _x in $(uci_get_list opensplit "$_r" src_mac); do is_valid_mac "$_x" && normalize_mac "$_x"; done | sort -u | _nft_join_elements 0)"
		if [ -n "$_smacs" ]; then
			printf '    set rule_%s_src_mac { type ether_addr; elements = { %s }; }\n' "$_sr" "$_smacs"
		fi

		_sv4="$(for _x in $(uci_get_list opensplit "$_r" src_ip); do is_valid_ipv4_cidr "$_x" && printf '%s\n' "$_x"; done | sort -u | _nft_join_elements 0)"
		if [ -n "$_sv4" ]; then
			printf '    set rule_%s_src_v4 { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\n' "$_sr" "$_sv4"
		fi

		_sv6="$(for _x in $(uci_get_list opensplit "$_r" src_ip6); do is_valid_ipv6_cidr "$_x" && printf '%s\n' "$_x"; done | sort -u | _nft_join_elements 0)"
		if [ -n "$_sv6" ]; then
			printf '    set rule_%s_src_v6 { type ipv6_addr; flags interval; auto-merge; elements = { %s }; }\n' "$_sr" "$_sv6"
		fi

		_dv4="$(for _x in $(uci_get_list opensplit "$_r" dst_ip); do is_valid_ipv4_cidr "$_x" && printf '%s\n' "$_x"; done | sort -u | _nft_join_elements 0)"
		if [ -n "$_dv4" ]; then
			printf '    set rule_%s_dst_v4 { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\n' "$_sr" "$_dv4"
		fi

		_dv6="$(for _x in $(uci_get_list opensplit "$_r" dst_ip6); do is_valid_ipv6_cidr "$_x" && printf '%s\n' "$_x"; done | sort -u | _nft_join_elements 0)"
		if [ -n "$_dv6" ]; then
			printf '    set rule_%s_dst_v6 { type ipv6_addr; flags interval; auto-merge; elements = { %s }; }\n' "$_sr" "$_dv6"
		fi
	done

	# --- Action Sub-Chains ---
	cat <<EOF

    # --- Action Sub-Chains ---
    chain action_direct {
        ct state != invalid ct mark set (ct mark & ${OPENSPLIT_CLEAR_MASK}) | ${OPENSPLIT_DIRECT_MARK}
        meta mark set (meta mark & ${OPENSPLIT_CLEAR_MASK}) counter name "cnt_direct" accept
    }
EOF

	for _gw in $GW_ENABLED_IDS; do
		_cname="$(nft_gw_chain_name "$_gw")"
		printf '\n    chain %s {\n' "$_cname"
		_nft_emit_gw_chain_rules "$_gw" "        " ""
		printf '    }\n'
	done

	printf '\n    # Established-connection mark restoration (PPE flowtable & PBR invariant)\n'
	printf '    chain restore_marks {\n'
	_nft_emit_restore_marks_rules "        " ""
	printf '    }\n'

	printf '\n    # Reply-direction (download) traffic accounting for classified flows\n'
	printf '    chain count_reply {\n'
	_nft_emit_count_reply_rules "        " ""
	printf '    }\n'

	# --- Per-Device Policy Chain (direct bypass or forced gateway, with per-device hit counters) ---
	printf '\n    chain bypass_devices {\n'
	for _dev_sec in $_enabled_devs; do
		_sd="$(sanitize_tag "$_dev_sec")"
		_dev_act="$(uci_get_option opensplit "$_dev_sec" action direct)"
		_dev_target="action_direct"
		if [ "$_dev_act" = "gateway" ]; then
			_dev_gw="$(uci_get_option opensplit "$_dev_sec" gateway "")"
			_dev_target="$(nft_gw_chain_name "$_dev_gw")"
		fi
		_dm="$(uci_get_option opensplit "$_dev_sec" mac "")"
		if [ -n "$_dm" ] && is_valid_mac "$_dm"; then
			printf '        ether saddr %s counter name "cnt_dev_%s" jump %s\n' "$(normalize_mac "$_dm")" "$_sd" "$_dev_target"
		fi
		_d4="$(uci_get_option opensplit "$_dev_sec" ipv4 "")"
		if [ -n "$_d4" ] && is_valid_ipv4_cidr "$_d4"; then
			printf '        ip saddr %s counter name "cnt_dev_%s" jump %s\n' "$_d4" "$_sd" "$_dev_target"
		fi
		_d6="$(uci_get_option opensplit "$_dev_sec" ipv6 "")"
		if [ -n "$_d6" ] && is_valid_ipv6_cidr "$_d6"; then
			printf '        ip6 saddr %s counter name "cnt_dev_%s" jump %s\n' "$_d6" "$_sd" "$_dev_target"
		fi
		_dsuf="$(uci_get_option opensplit "$_dev_sec" ipv6_suffix "")"
		if [ -n "$_dsuf" ] && is_valid_ipv6_suffix "$_dsuf"; then
			printf '        ip6 saddr & ::ffff:ffff:ffff:ffff == %s counter name "cnt_dev_%s" jump %s\n' "$_dsuf" "$_sd" "$_dev_target"
		fi
	done
	cat <<EOF
        ether saddr @direct_macs jump action_direct
        ip saddr @direct_src_v4 jump action_direct
        ip6 saddr @direct_src_v6 jump action_direct
    }
EOF

	# --- Main Ingress Classification Chain ---
	cat <<EOF

    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;

        # 0. Count reply-direction (download) packets for OpenSplit-classified flows
        ct direction reply jump count_reply

        # 1. Only inspect configured LAN ingress interfaces
        iifname != @lan_ifaces accept

        # 2. Anti-loop: accept traffic originating from bypass gateways immediately
        ether saddr @bypass_gw_mac accept
        ip saddr @bypass_gw_v4 accept
        ip6 saddr @bypass_gw_v6 accept

        # 3. Local / LAN-to-LAN / Wi-Fi-to-LAN / Multicast / Dynamic LAN IPv6 PD early accept
        fib daddr type { local, broadcast, multicast, anycast } accept
        ip daddr @local_v4 accept
        ip6 daddr @local_v6 accept

        # 4. O(1) Fast-path for already-direct connections
        ct mark & ${OPENSPLIT_MARK_MASK} == ${OPENSPLIT_DIRECT_MARK} counter name "cnt_direct" accept

        # 5. Per-device direct bypass (must precede restore_marks so newly added
        #    bypass devices immediately override any stale proxy ct mark)
        jump bypass_devices

        # 6. Restore meta mark for established bypass-gateway connections
        jump restore_marks

        # 7. User split-routing rules (ascending priority)
EOF

	# Emit split-routing rules
	for _r in $_rules; do
		_sr="$(sanitize_tag "$_r")"
		_act="$(uci_get_option opensplit "$_r" action gateway)"
		_target_chain="action_direct"

		if [ "$_act" = "gateway" ]; then
			_rgw="$(uci_get_option opensplit "$_r" gateway "")"
			if [ -z "$_rgw" ] || [ "$(gw_var "$_rgw" ENABLED)" != "1" ]; then
				log_warn "Rule '$_r' references disabled/unknown gateway '$_rgw'; skipping"
				continue
			fi
			_target_chain="$(nft_gw_chain_name "$_rgw")"
		fi

		_proto="$(uci_get_option opensplit "$_r" proto all)"
		_ports_csv=""
		for _ps in $(uci_get_list opensplit "$_r" dst_port); do
			if is_valid_port_spec "$_ps"; then
				_ports_csv="${_ports_csv}${_ports_csv:+, }${_ps}"
			else
				log_warn "Rule '$_r' has invalid dst_port '$_ps'; ignoring"
			fi
		done

		# Build src selectors (each line: "<fam>|<expr>", fam in any|v4|v6)
		_has_src=0
		_src_items=""
		if [ -n "$(for _x in $(uci_get_list opensplit "$_r" src_mac); do is_valid_mac "$_x" && echo 1; done)" ]; then
			_has_src=1
			_src_items="${_src_items}any|ether saddr @rule_${_sr}_src_mac
"
		fi
		if [ -n "$(for _x in $(uci_get_list opensplit "$_r" src_ip); do is_valid_ipv4_cidr "$_x" && echo 1; done)" ]; then
			_has_src=1
			_src_items="${_src_items}v4|ip saddr @rule_${_sr}_src_v4
"
		fi
		if [ -n "$(for _x in $(uci_get_list opensplit "$_r" src_ip6); do is_valid_ipv6_cidr "$_x" && echo 1; done)" ]; then
			_has_src=1
			_src_items="${_src_items}v6|ip6 saddr @rule_${_sr}_src_v6
"
		fi
		if [ "$_has_src" = "0" ]; then
			_src_items="any|
"
		fi

		# Build dst selectors (each line: "<fam>|<expr>", fam in any|v4|v6)
		_has_dst=0
		_dst_items=""
		for _tag in $(uci_get_list opensplit "$_r" geoip); do
			_st="$(sanitize_tag "$_tag")"
			[ -n "$_st" ] || continue
			_has_dst=1
			_dst_items="${_dst_items}v4|ip daddr @geoip_${_st}_v4
v6|ip6 daddr @geoip_${_st}_v6
"
		done
		for _tag in $(uci_get_list opensplit "$_r" geosite); do
			_st="$(sanitize_tag "$_tag")"
			[ -n "$_st" ] || continue
			_has_dst=1
			_dst_items="${_dst_items}v4|ip daddr @geosite_${_st}_v4
v6|ip6 daddr @geosite_${_st}_v6
"
		done
		if [ -n "$(uci_get_list opensplit "$_r" domain)" ]; then
			_has_dst=1
			_dst_items="${_dst_items}v4|ip daddr @rule_${_sr}_dom_v4
v6|ip6 daddr @rule_${_sr}_dom_v6
"
		fi
		if [ -n "$(for _x in $(uci_get_list opensplit "$_r" dst_ip); do is_valid_ipv4_cidr "$_x" && echo 1; done)" ]; then
			_has_dst=1
			_dst_items="${_dst_items}v4|ip daddr @rule_${_sr}_dst_v4
"
		fi
		if [ -n "$(for _x in $(uci_get_list opensplit "$_r" dst_ip6); do is_valid_ipv6_cidr "$_x" && echo 1; done)" ]; then
			_has_dst=1
			_dst_items="${_dst_items}v6|ip6 daddr @rule_${_sr}_dst_v6
"
		fi
		if [ "$_has_dst" = "0" ]; then
			_dst_items="any|
"
		fi

		printf '        # rule: %s (action=%s)\n' "$_r" "$_act"

		# Cartesian product of compatible (src, dst) pairs: (src_OR) AND (proto/port) AND (dst_OR)
		printf '%s' "$_src_items" | while IFS='|' read -r _sfam _sexpr; do
			[ -n "$_sfam" ] || continue
			printf '%s' "$_dst_items" | while IFS='|' read -r _dfam _dexpr; do
				[ -n "$_dfam" ] || continue
				# Skip incompatible IPv4 src + IPv6 dst (or vice versa)
				if [ "$_sfam" = "v4" ] && [ "$_dfam" = "v6" ]; then
					continue
				fi
				if [ "$_sfam" = "v6" ] && [ "$_dfam" = "v4" ]; then
					continue
				fi

				_eff_fam="any"
				if [ "$_sfam" = "v4" ] || [ "$_dfam" = "v4" ]; then
					_eff_fam="v4"
				elif [ "$_sfam" = "v6" ] || [ "$_dfam" = "v6" ]; then
					_eff_fam="v6"
				fi

				_pexpr="$(_nft_proto_port_expr "$_proto" "$_ports_csv" "$_eff_fam")"
				_rule_line=""
				[ -n "$_sexpr" ] && _rule_line="${_sexpr}"
				[ -n "$_pexpr" ] && _rule_line="${_rule_line}${_rule_line:+ }${_pexpr}"
				[ -n "$_dexpr" ] && _rule_line="${_rule_line}${_rule_line:+ }${_dexpr}"

				if [ -n "$_rule_line" ]; then
					printf '        %s counter name "cnt_rule_%s" jump %s\n' "$_rule_line" "$_sr" "$_target_chain"
				else
					printf '        counter name "cnt_rule_%s" jump %s\n' "$_sr" "$_target_chain"
				fi
			done
		done
	done

	# --- 7b. Fake-IP Fallback (RFC 2544 198.18.0.0/15 — never WAN-routable) ---
	# Protects LAN clients holding cached Fake-IPs across table reloads / DNS cache hits.
	if [ "$OPENSPLIT_DEFAULT_POLICY" = "direct" ] || [ "$(gw_var "$OPENSPLIT_DEFAULT_POLICY" ENABLED)" != "1" ]; then
		_fakeip_gw="$(route_find_primary_v4_gateway)"
		if [ -n "$_fakeip_gw" ]; then
			printf '\n        # 7b. Fake-IP fallback (198.18.0.0/15 -> %s)\n' "$_fakeip_gw"
			printf '        ip daddr 198.18.0.0/15 jump %s\n' "$(nft_gw_chain_name "$_fakeip_gw")"
		fi
	fi

	# --- 8. Default Policy ---
	printf '\n        # 8. Default policy (%s)\n' "$OPENSPLIT_DEFAULT_POLICY"
	if [ "$OPENSPLIT_DEFAULT_POLICY" != "direct" ] && [ "$(gw_var "$OPENSPLIT_DEFAULT_POLICY" ENABLED)" = "1" ]; then
		printf '        jump %s\n' "$(nft_gw_chain_name "$OPENSPLIT_DEFAULT_POLICY")"
	else
		printf '        jump action_direct\n'
	fi

	cat <<EOF
    }

    # --- Single-Arm IPv6 Anti-Redirect Chain ---
    # Linux lacks net.ipv6.conf.*.send_redirects; drop ICMPv6 Type 137 here.
    chain output {
        type filter hook output priority filter; policy accept;
        oifname @single_arm_ifaces icmpv6 type nd-redirect counter drop
    }
}
EOF
}

# Generate ruleset to $OPENSPLIT_STATE_DIR/opensplit.nft and atomically apply it
nft_apply_full() {
	ensure_dir "$OPENSPLIT_STATE_DIR"
	_nft_file="${OPENSPLIT_STATE_DIR}/opensplit.nft"
	nft_generate_ruleset | atomic_write_stdin "$_nft_file"

	if [ "$OPENSPLIT_DRY_RUN" = "1" ]; then
		log_info "[dry-run] Generated nftables ruleset at $_nft_file"
		return 0
	fi

	if ! command -v nft >/dev/null 2>&1; then
		log_error "nft binary not found in PATH"
		return 1
	fi

	if nft -f "$_nft_file"; then
		log_info "Applied table inet opensplit atomically from $_nft_file"
		return 0
	else
		log_error "Failed to apply nftables ruleset from $_nft_file"
		return 1
	fi
}

# ------------------------------------------------------------------------------
# Fast Atomic Failover / Failback Transaction (ARCHITECTURE.md §5.2)
# Swaps ONLY mark_gw_* and restore_marks chains — NEVER flushes Geo sets!
# ------------------------------------------------------------------------------

nft_generate_failover_tx() {
	route_load_gateways
	for _gw in $GW_ENABLED_IDS; do
		_cname="$(nft_gw_chain_name "$_gw")"
		printf 'flush chain inet opensplit %s\n' "$_cname"
		_nft_emit_gw_chain_rules "$_gw" "" "add rule inet opensplit ${_cname} "
	done
	printf 'flush chain inet opensplit restore_marks\n'
	_nft_emit_restore_marks_rules "" "add rule inet opensplit restore_marks "
}

nft_apply_failover() {
	ensure_dir "$OPENSPLIT_STATE_DIR"
	_tx_file="${OPENSPLIT_STATE_DIR}/failover.nft"
	nft_generate_failover_tx | atomic_write_stdin "$_tx_file"

	if [ "$OPENSPLIT_DRY_RUN" = "1" ]; then
		log_info "[dry-run] Generated fast failover nft transaction at $_tx_file"
		return 0
	fi

	if ! command -v nft >/dev/null 2>&1; then
		log_error "nft binary not found in PATH"
		return 1
	fi

	if nft -f - < "$_tx_file"; then
		log_info "Applied fast atomic failover chain swap (Geo sets untouched)"
		return 0
	else
		log_error "Fast atomic failover nft transaction failed"
		return 1
	fi
}

# ------------------------------------------------------------------------------
# Dynamic LAN IPv6 PD Prefix Set Refresh (ARCHITECTURE.md §5.3)
# ------------------------------------------------------------------------------

nft_refresh_local_v6() {
	ensure_dir "$OPENSPLIT_STATE_DIR"
	_elems="$(_nft_local_v6_elements)"
	_tx_file="${OPENSPLIT_STATE_DIR}/local_v6.nft"
	{
		printf 'flush set inet opensplit local_v6\n'
		printf 'add element inet opensplit local_v6 { %s }\n' "$_elems"
	} | atomic_write_stdin "$_tx_file"

	if [ "$OPENSPLIT_DRY_RUN" = "1" ]; then
		log_info "[dry-run] Would refresh local_v6 set: $_elems"
		return 0
	fi

	if ! command -v nft >/dev/null 2>&1; then
		return 1
	fi

	# Only apply if table inet opensplit is currently loaded
	if nft list table inet opensplit >/dev/null 2>&1; then
		nft -f - < "$_tx_file"
		log_info "Atomically refreshed set inet opensplit local_v6"
	fi
	return 0
}

# ------------------------------------------------------------------------------
# Teardown & Live Counter Extraction
# ------------------------------------------------------------------------------

# Safely remove ONLY table inet opensplit (never touches fw4 or flush ruleset)
nft_teardown() {
	if [ "$OPENSPLIT_DRY_RUN" = "1" ]; then
		log_info "[dry-run] Would delete table inet opensplit"
		return 0
	fi
	if command -v nft >/dev/null 2>&1; then
		if nft list table inet opensplit >/dev/null 2>&1; then
			nft delete table inet opensplit 2>/dev/null || true
			log_info "Deleted table inet opensplit (fw4 untouched)"
		fi
	fi
	return 0
}

nft_table_exists() {
	command -v nft >/dev/null 2>&1 && nft list table inet opensplit >/dev/null 2>&1
}

# ------------------------------------------------------------------------------
# Conntrack Traffic Accounting (captures hardware/software offloaded flows)
# ------------------------------------------------------------------------------

# Poll (or seed/clear) cumulative per-bucket packet/byte totals from
# /proc/net/nf_conntrack (when net.netfilter.nf_conntrack_acct=1).
# Captures upload + download traffic including [HW_OFFLOAD] (PPE/NSS) & ECM flows.
# Usage: _nft_poll_conntrack_acct [poll|seed]
_nft_poll_conntrack_acct() {
	_mode="${1:-poll}"
	_state_file="${OPENSPLIT_STATE_DIR}/conntrack_acct.state"
	_ct_file="${SYS_ROOT}/proc/net/nf_conntrack"

	_use_cmd=0
	if [ ! -r "$_ct_file" ]; then
		if [ -z "$SYS_ROOT" ] && command -v conntrack >/dev/null 2>&1; then
			_use_cmd=1
		else
			return 0
		fi
	fi

	ensure_dir "$OPENSPLIT_STATE_DIR"
	if ! opensplit_lock acct 5; then
		_nft_read_conntrack_acct_totals
		return 0
	fi

	_tmp_file="${_state_file}.tmp.$$"

	_mask_dec="$(hex_to_dec "$OPENSPLIT_MARK_MASK")"
	_direct_dec="$(hex_to_dec "$OPENSPLIT_DIRECT_MARK")"
	_gw_map=""
	for _gw in $GW_ENABLED_IDS; do
		_gm="$(gw_var "$_gw" FWMARK)"
		if [ -n "$_gm" ]; then
			_gm_dec="$(hex_to_dec "$_gm")"
			_gw_map="${_gw_map}${_gw_map:+ }${_gm_dec}=${_gw}"
		fi
	done

	_awk_prog='
		function bit_and(a, b,    res, bit) {
			res = 0
			bit = 1
			while (a > 0 && b > 0) {
				if ((a % 2) == 1 && (b % 2) == 1) res += bit
				a = int(a / 2)
				b = int(b / 2)
				bit *= 2
			}
			return res
		}
		BEGIN {
			mask_num = mask_dec + 0
			n_map = split(gw_map, pairs, " ")
			for (i = 1; i <= n_map; i++) {
				eq = index(pairs[i], "=")
				if (eq > 1) {
					mk = substr(pairs[i], 1, eq - 1) + 0
					gid = substr(pairs[i], eq + 1)
					mark_bucket[mk] = gid
				}
			}
			mark_bucket[direct_dec + 0] = "direct"

			state_existed = 0
			if (mode != "seed" && state_file != "") {
				while ((getline line < state_file) > 0) {
					state_existed = 1
					nf = split(line, f, "\t")
					if (f[1] == "TOTAL" && nf >= 4) {
						total_p[f[2]] = f[3] + 0
						total_b[f[2]] = f[4] + 0
					} else if (f[1] == "FLOW" && nf >= 4) {
						prev_p[f[2]] = f[3] + 0
						prev_b[f[2]] = f[4] + 0
					}
				}
				close(state_file)
			}
			seen_acct = 0
		}
		{
			# Reject unmarked or non-OpenSplit lines BEFORE accessing $1..$NF so BusyBox awk
			# skips expensive field splitting on irrelevant conntrack rows.
			if (!seen_acct && index($0, "bytes=") > 0) {
				seen_acct = 1
			}
			pm = index($0, " mark=")
			if (pm > 0) {
				mark_val = substr($0, pm + 6) + 0
			} else if (index($0, "mark=") == 1) {
				mark_val = substr($0, 6) + 0
			} else {
				next
			}
			if (mark_val <= 0) next

			# Memoize mark -> bucket lookup (unique mark values are tiny, typically < 10)
			if (mark_val in mark_cache) {
				bucket = mark_cache[mark_val]
			} else {
				masked = bit_and(mark_val, mask_num)
				bucket = (masked in mark_bucket) ? mark_bucket[masked] : ""
				mark_cache[mark_val] = bucket
			}
			if (bucket == "") next
			if (index($0, "bytes=") == 0) next

			# O(1) fast-path for standard /proc/net/nf_conntrack TCP/UDP rows
			fast_ok = 0
			if (($1 == "ipv4" || $1 == "ipv6") && ($3 == "tcp" || $3 == "udp")) {
				o = (index($6, "src=") == 1) ? 6 : ((index($7, "src=") == 1) ? 7 : 0)
				if (o > 0 \
					&& index($(o + 1), "dst=") == 1 \
					&& index($(o + 2), "sport=") == 1 \
					&& index($(o + 3), "dport=") == 1 \
					&& index($(o + 4), "packets=") == 1 \
					&& index($(o + 5), "bytes=") == 1) {
					r = (index($(o + 6), "[") == 1) ? (o + 7) : (o + 6)
					if (index($(r + 4), "packets=") == 1 && index($(r + 5), "bytes=") == 1) {
						pz = index($0, " zone=")
						if (pz == 0) {
							zone_val = "0"
							fast_ok = 1
						} else {
							z_tail = substr($0, pz + 6)
							if (z_tail == "0" || index(z_tail, "0 ") == 1) {
								zone_val = "0"
								fast_ok = 1
							}
						}
						if (fast_ok) {
							fam = $1
							proto = $3
							orig_src = substr($o, 5)
							orig_dst = substr($(o + 1), 5)
							orig_sp = substr($(o + 2), 7)
							orig_dp = substr($(o + 3), 7)
							orig_id = ""
							fp = (substr($(o + 4), 9) + 0) + (substr($(r + 4), 9) + 0)
							fb = (substr($(o + 5), 7) + 0) + (substr($(r + 5), 7) + 0)
							has_b = 1
						}
					}
				}
			}

			if (!fast_ok) {
				if ($1 == "ipv4" || $1 == "ipv6") {
					fam = $1
					proto = $3
				} else {
					proto = $1
					fam = (index($0, ":") > 0) ? "ipv6" : "ipv4"
				}

				orig_src = ""; orig_dst = ""; orig_sp = ""; orig_dp = ""; orig_id = ""
				zone_val = "0"
				fp = 0; fb = 0; has_b = 0

				for (i = 1; i <= NF; i++) {
					tok = $i
					if (index(tok, "src=") == 1) {
						if (orig_src == "") orig_src = substr(tok, 5)
					} else if (index(tok, "dst=") == 1) {
						if (orig_dst == "") orig_dst = substr(tok, 5)
					} else if (index(tok, "sport=") == 1) {
						if (orig_sp == "") orig_sp = substr(tok, 7)
					} else if (index(tok, "dport=") == 1) {
						if (orig_dp == "") orig_dp = substr(tok, 7)
					} else if (index(tok, "type=") == 1) {
						if (orig_sp == "") orig_sp = substr(tok, 6)
					} else if (index(tok, "code=") == 1) {
						if (orig_dp == "") orig_dp = substr(tok, 6)
					} else if (index(tok, "id=") == 1) {
						if (orig_id == "") orig_id = substr(tok, 4)
					} else if (index(tok, "packets=") == 1) {
						fp += substr(tok, 9) + 0
					} else if (index(tok, "bytes=") == 1) {
						fb += substr(tok, 7) + 0
						has_b = 1
					} else if (index(tok, "zone=") == 1) {
						zone_val = substr(tok, 6)
					}
				}
				if (!has_b) next
			}

			key = fam "|" proto "|" zone_val "|" orig_src "|" orig_dst "|" orig_sp "|" orig_dp "|" orig_id
			cur_p[key] = fp
			cur_b[key] = fb

			if (mode != "seed") {
				if ((key in prev_b) && fb >= prev_b[key] && fp >= prev_p[key]) {
					dp = fp - prev_p[key]
					db = fb - prev_b[key]
				} else {
					dp = fp
					db = fb
				}
				total_p[bucket] += dp
				total_b[bucket] += db
			}
		}
		END {
			if (tmp_file != "" && (seen_acct || state_existed)) {
				printf "# opensplit conntrack acct v1\n" > tmp_file
				for (b in total_b) {
					printf "TOTAL\t%s\t%.0f\t%.0f\n", b, total_p[b] + 0, total_b[b] + 0 >> tmp_file
				}
				for (k in cur_b) {
					printf "FLOW\t%s\t%.0f\t%.0f\n", k, cur_p[k] + 0, cur_b[k] + 0 >> tmp_file
				}
				close(tmp_file)
			}
			if (mode != "seed") {
				for (b in total_b) {
					printf "CT\t%s\t%.0f\t%.0f\n", b, total_p[b] + 0, total_b[b] + 0
				}
			}
		}'

	if [ "$_use_cmd" = "1" ]; then
		conntrack -L 2>/dev/null | awk \
			-v mode="$_mode" \
			-v state_file="$_state_file" \
			-v tmp_file="$_tmp_file" \
			-v mask_dec="$_mask_dec" \
			-v direct_dec="$_direct_dec" \
			-v gw_map="$_gw_map" \
			"$_awk_prog"
	else
		awk \
			-v mode="$_mode" \
			-v state_file="$_state_file" \
			-v tmp_file="$_tmp_file" \
			-v mask_dec="$_mask_dec" \
			-v direct_dec="$_direct_dec" \
			-v gw_map="$_gw_map" \
			"$_awk_prog" "$_ct_file" 2>/dev/null || true
	fi

	if [ -f "$_tmp_file" ]; then
		mv -f "$_tmp_file" "$_state_file" 2>/dev/null || rm -f "$_tmp_file" 2>/dev/null || true
	fi
	opensplit_unlock acct
}

# Read only cached TOTAL lines from the top of conntrack_acct.state without scanning nf_conntrack
_nft_read_conntrack_acct_totals() {
	_state_file="${OPENSPLIT_STATE_DIR}/conntrack_acct.state"
	[ -r "$_state_file" ] || return 0
	awk -F'\t' '
		$1 == "TOTAL" && NF >= 4 {
			printf "CT\t%s\t%.0f\t%.0f\n", $2, $3 + 0, $4 + 0
			next
		}
		$1 == "FLOW" {
			exit
		}
	' "$_state_file" 2>/dev/null || true
}

# Reset or seed cumulative conntrack traffic state (called on start/stop)
nft_reset_traffic_acct() {
	_action="${1:-clear}"
	_state_file="${OPENSPLIT_STATE_DIR}/conntrack_acct.state"
	rm -f "$_state_file" 2>/dev/null || true
	if [ "$_action" = "seed" ]; then
		route_ensure_gateways_loaded
		_nft_poll_conntrack_acct seed >/dev/null
	fi
}

# Lightweight periodic conntrack accounting poll for watchdog daemon
nft_poll_conntrack_acct_only() {
	route_ensure_gateways_loaded
	_nft_poll_conntrack_acct poll >/dev/null
}

# Count enabled UCI rule and bypass_device sections in a single uci show pass
_nft_count_enabled_rules_and_devices() {
	os_uci -q show opensplit 2>/dev/null | awk '
		BEGIN { rc = 0; dc = 0 }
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
				else if (rhs == "bypass_device") is_dev[lhs] = 1
			} else {
				sec = substr(lhs, 1, dot - 1)
				opt = substr(lhs, dot + 1)
				if (opt == "enabled") {
					low = tolower(rhs)
					if (low == "1" || low == "true" || low == "yes" || low == "on") {
						en[sec] = 1
					} else {
						en[sec] = 0
					}
				}
			}
		}
		END {
			for (s in is_rule) {
				if (!(s in en) || en[s] == 1) rc++
			}
			for (s in is_dev) {
				if (!(s in en) || en[s] == 1) dc++
			}
			printf "%d %d\n", rc, dc
		}'
}

# Extract live packet/byte counters from table inet opensplit and conntrack accounting
# for state.json "stats" (combines bidirectional nft named counters + offloaded conntrack stats).
# Optional $1: "1" (default, active) or "0" (service stopped -> zero counters, no state write).
# Optional $2: "0" (default, poll live conntrack) or "1" (reuse cached conntrack_acct.state TOTALs).
nft_get_counters_json() {
	_active="${1:-1}"
	_skip_ct_poll="${2:-0}"
	route_ensure_gateways_loaded

	_cnt_pair="$(_nft_count_enabled_rules_and_devices)"
	set -- $_cnt_pair
	_rules_cnt="${1:-0}"
	_dev_cnt="${2:-0}"

	if [ "$_active" = "0" ]; then
		_gw_z=""
		for _gw in $GW_ENABLED_IDS; do
			_k="$(json_str "$_gw")"
			_gw_z="${_gw_z}${_gw_z:+,}${_k}:0"
		done
		printf '{"rules_count":%s,"bypass_devices_count":%s,"direct_packets":0,"direct_bytes":0,"gateway_packets":{%s},"gateway_bytes":{%s},"rule_packets":{},"rule_bytes":{},"device_packets":{},"device_bytes":{}}' \
			"$_rules_cnt" "$_dev_cnt" "$_gw_z" "$_gw_z"
		return 0
	fi

	# Prefer fast `nft list counters table inet opensplit` (avoids dumping huge GeoIP sets)
	_nft_out=""
	if command -v nft >/dev/null 2>&1; then
		_nft_out="$(nft list counters table inet opensplit 2>/dev/null || true)"
		case "$_nft_out" in
			*"counter "*) ;;
			*) _nft_out="$(nft list table inet opensplit 2>/dev/null || true)" ;;
		esac
	fi

	# Build gateway, rule, and device named-counter mappings for single-pass awk parsing
	_gw_cnt_map=""
	_gw_chain_map=""
	_gw_mark_map=""
	for _gw in $GW_ENABLED_IDS; do
		_cn="$(nft_gw_counter_name "$_gw")"
		_ch="$(nft_gw_chain_name "$_gw")"
		_gm="$(gw_var "$_gw" FWMARK)"
		_gw_cnt_map="${_gw_cnt_map}${_gw_cnt_map:+ }${_cn}=${_gw}"
		_gw_chain_map="${_gw_chain_map}${_gw_chain_map:+ }${_ch}=${_gw}"
		if [ -n "$_gm" ]; then
			_gw_mark_map="${_gw_mark_map}${_gw_mark_map:+ }${_gm}=${_gw}"
		fi
	done

	_rule_cnt_map=""
	for _r in $(uci_list_sections opensplit rule); do
		_sr="$(sanitize_tag "$_r")"
		_rule_cnt_map="${_rule_cnt_map}${_rule_cnt_map:+ }cnt_rule_${_sr}=${_r}"
	done

	_dev_cnt_map=""
	for _d in $(uci_list_sections opensplit bypass_device); do
		_sd="$(sanitize_tag "$_d")"
		_dev_cnt_map="${_dev_cnt_map}${_dev_cnt_map:+ }cnt_dev_${_sd}=${_d}"
	done

	_nft_lines=""
	if [ -n "$_nft_out" ]; then
		_nft_lines="$(printf '%s\n' "$_nft_out" | awk \
			-v gw_cnt_map="$_gw_cnt_map" \
			-v gw_chain_map="$_gw_chain_map" \
			-v gw_mark_map="$_gw_mark_map" \
			-v rule_cnt_map="$_rule_cnt_map" \
			-v dev_cnt_map="$_dev_cnt_map" \
			-v direct_mark="$OPENSPLIT_DIRECT_MARK" '
			BEGIN {
				cnt_to_bucket["cnt_direct"] = "direct"
				n = split(gw_cnt_map, a, " ")
				for (i = 1; i <= n; i++) {
					eq = index(a[i], "=")
					if (eq > 1) cnt_to_bucket[substr(a[i], 1, eq - 1)] = substr(a[i], eq + 1)
				}
				n = split(rule_cnt_map, a, " ")
				for (i = 1; i <= n; i++) {
					eq = index(a[i], "=")
					if (eq > 1) cnt_to_rule[substr(a[i], 1, eq - 1)] = substr(a[i], eq + 1)
				}
				n = split(dev_cnt_map, a, " ")
				for (i = 1; i <= n; i++) {
					eq = index(a[i], "=")
					if (eq > 1) cnt_to_dev[substr(a[i], 1, eq - 1)] = substr(a[i], eq + 1)
				}
				chain_to_bucket["action_direct"] = "direct"
				n = split(gw_chain_map, a, " ")
				for (i = 1; i <= n; i++) {
					eq = index(a[i], "=")
					if (eq > 1) chain_to_bucket[substr(a[i], 1, eq - 1)] = substr(a[i], eq + 1)
				}
				n = split(gw_mark_map, a, " ")
				for (i = 1; i <= n; i++) {
					eq = index(a[i], "=")
					if (eq > 1) mark_to_bucket[tolower(substr(a[i], 1, eq - 1))] = substr(a[i], eq + 1)
				}
				dm_low = tolower(direct_mark)
				cur_kind = ""
				cur_cnt = ""
				cur_chain = ""
				found_named = 0
			}
			# Named counter block: counter cnt_direct / cnt_gw_* / cnt_rule_* / cnt_dev_*
			$1 == "counter" && (($2 in cnt_to_bucket) || ($2 in cnt_to_rule) || ($2 in cnt_to_dev)) {
				if ($2 in cnt_to_bucket) {
					cur_kind = "NFT"
					cur_cnt = cnt_to_bucket[$2]
					found_named = 1
				} else if ($2 in cnt_to_rule) {
					cur_kind = "RULE"
					cur_cnt = cnt_to_rule[$2]
				} else {
					cur_kind = "DEV"
					cur_cnt = cnt_to_dev[$2]
				}
				for (i = 3; i <= NF; i++) {
					if ($i == "packets" && i < NF) {
						if (cur_kind == "NFT") named_p[cur_cnt] += $(i+1) + 0
						else if (cur_kind == "RULE") rule_p[cur_cnt] += $(i+1) + 0
						else dev_p[cur_cnt] += $(i+1) + 0
					}
					if ($i == "bytes" && i < NF) {
						if (cur_kind == "NFT") named_b[cur_cnt] += $(i+1) + 0
						else if (cur_kind == "RULE") rule_b[cur_cnt] += $(i+1) + 0
						else dev_b[cur_cnt] += $(i+1) + 0
					}
				}
				if ($0 ~ /\}/) { cur_cnt = ""; cur_kind = "" }
				next
			}
			cur_cnt != "" {
				for (i = 1; i <= NF; i++) {
					if ($i == "packets" && i < NF) {
						if (cur_kind == "NFT") named_p[cur_cnt] += $(i+1) + 0
						else if (cur_kind == "RULE") rule_p[cur_cnt] += $(i+1) + 0
						else dev_p[cur_cnt] += $(i+1) + 0
					}
					if ($i == "bytes" && i < NF) {
						if (cur_kind == "NFT") named_b[cur_cnt] += $(i+1) + 0
						else if (cur_kind == "RULE") rule_b[cur_cnt] += $(i+1) + 0
						else dev_b[cur_cnt] += $(i+1) + 0
					}
				}
				if ($0 ~ /\}/) { cur_cnt = ""; cur_kind = "" }
				next
			}
			# Legacy fallback: inline chain rule counters (action_direct, prerouting, mark_gw_*, restore_marks)
			$1 == "chain" && NF >= 2 {
				cur_chain = $2
				next
			}
			cur_chain != "" && /^[ \t]*\}[ \t]*$/ {
				cur_chain = ""
				next
			}
			cur_chain != "" && /counter packets/ {
				pk = 0; by = 0
				for (i = 1; i <= NF; i++) {
					if ($i == "packets" && i < NF) pk = $(i+1) + 0
					if ($i == "bytes" && i < NF)   by = $(i+1) + 0
				}
				bkt = ""
				low = tolower($0)
				if (cur_chain in chain_to_bucket) {
					bkt = chain_to_bucket[cur_chain]
				} else if (cur_chain == "prerouting" && index(low, dm_low) > 0) {
					bkt = "direct"
				} else if (cur_chain == "restore_marks") {
					if (index(low, "| " dm_low) > 0) {
						bkt = "direct"
					} else {
						for (mk in mark_to_bucket) {
							if (index(low, "| " mk) > 0) {
								bkt = mark_to_bucket[mk]
								break
							}
						}
					}
				}
				if (bkt != "") {
					leg_p[bkt] += pk
					leg_b[bkt] += by
				}
			}
			END {
				if (found_named) {
					for (b in named_b) {
						printf "NFT\t%s\t%.0f\t%.0f\n", b, named_p[b] + 0, named_b[b] + 0
					}
				} else {
					for (b in leg_b) {
						printf "NFT\t%s\t%.0f\t%.0f\n", b, leg_p[b] + 0, leg_b[b] + 0
					}
				}
				for (r in rule_b) {
					printf "RULE\t%s\t%.0f\t%.0f\n", r, rule_p[r] + 0, rule_b[r] + 0
				}
				for (d in dev_b) {
					printf "DEV\t%s\t%.0f\t%.0f\n", d, dev_p[d] + 0, dev_b[d] + 0
				}
			}')"
	fi

	if [ "$_skip_ct_poll" = "1" ] && [ -r "${OPENSPLIT_STATE_DIR}/conntrack_acct.state" ]; then
		_ct_lines="$(_nft_read_conntrack_acct_totals)"
	else
		_ct_lines="$(_nft_poll_conntrack_acct poll)"
	fi

	# Combine NFT named counters and conntrack accounting using 64-bit safe max() per bucket
	{
		[ -n "$_nft_lines" ] && printf '%s\n' "$_nft_lines"
		[ -n "$_ct_lines" ] && printf '%s\n' "$_ct_lines"
	} | awk \
		-v rules_cnt="$_rules_cnt" \
		-v dev_cnt="$_dev_cnt" \
		-v gw_ids="$GW_ENABLED_IDS" '
		{
			if (NF < 4) next
			src = $1; b = $2; p = $3 + 0; by = $4 + 0
			if (src == "NFT") {
				nft_p[b] = p
				nft_b[b] = by
			} else if (src == "CT") {
				ct_p[b] = p
				ct_b[b] = by
			} else if (src == "RULE") {
				rp[b] = p
				rb[b] = by
			} else if (src == "DEV") {
				devp[b] = p
				devb[b] = by
			}
		}
		function pick_max(a, b) {
			return (a + 0 >= b + 0) ? (a + 0) : (b + 0)
		}
		function json_esc_key(s) {
			gsub(/\\/, "\\\\", s)
			gsub(/"/, "\\\"", s)
			return s
		}
		END {
			dp = pick_max(nft_p["direct"], ct_p["direct"])
			db = pick_max(nft_b["direct"], ct_b["direct"])
			n = split(gw_ids, gws, " ")
			gp_json = ""
			gb_json = ""
			for (i = 1; i <= n; i++) {
				g = gws[i]
				if (g == "") continue
				gp = pick_max(nft_p[g], ct_p[g])
				gb = pick_max(nft_b[g], ct_b[g])
				if (gp_json != "") {
					gp_json = gp_json ","
					gb_json = gb_json ","
				}
				gp_json = gp_json sprintf("\"%s\":%.0f", json_esc_key(g), gp)
				gb_json = gb_json sprintf("\"%s\":%.0f", json_esc_key(g), gb)
			}
			rp_json = ""; rb_json = ""
			for (k in rp) {
				if (rp_json != "") { rp_json = rp_json ","; rb_json = rb_json "," }
				ek = json_esc_key(k)
				rp_json = rp_json sprintf("\"%s\":%.0f", ek, rp[k] + 0)
				rb_json = rb_json sprintf("\"%s\":%.0f", ek, rb[k] + 0)
			}
			dvp_json = ""; dvb_json = ""
			for (k in devp) {
				if (dvp_json != "") { dvp_json = dvp_json ","; dvb_json = dvb_json "," }
				ek = json_esc_key(k)
				dvp_json = dvp_json sprintf("\"%s\":%.0f", ek, devp[k] + 0)
				dvb_json = dvb_json sprintf("\"%s\":%.0f", ek, devb[k] + 0)
			}
			printf "{\"rules_count\":%d,\"bypass_devices_count\":%d,\"direct_packets\":%.0f,\"direct_bytes\":%.0f,\"gateway_packets\":{%s},\"gateway_bytes\":{%s},\"rule_packets\":{%s},\"rule_bytes\":{%s},\"device_packets\":{%s},\"device_bytes\":{%s}}", \
				rules_cnt + 0, dev_cnt + 0, dp, db, gp_json, gb_json, rp_json, rb_json, dvp_json, dvb_json
		}'
}
