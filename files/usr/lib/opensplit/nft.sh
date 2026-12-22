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
		printf '%s%smeta nfproto ipv4 meta mark set (meta mark & %s) | %s ct mark set (ct mark & %s) | %s counter accept\n' \
			"$_indent" "$_prefix" "$OPENSPLIT_CLEAR_MASK" "$_m4" "$OPENSPLIT_CLEAR_MASK" "$_m4"
	fi

	# IPv6
	_eff6="$(route_resolve_effective_gateway "$_gw" v6)"
	if [ "$_eff6" = "direct" ]; then
		printf '%s%smeta nfproto ipv6 jump action_direct\n' "$_indent" "$_prefix"
	else
		_m6="$(gw_var "$_eff6" FWMARK)"
		printf '%s%smeta nfproto ipv6 meta mark set (meta mark & %s) | %s ct mark set (ct mark & %s) | %s counter accept\n' \
			"$_indent" "$_prefix" "$OPENSPLIT_CLEAR_MASK" "$_m6" "$OPENSPLIT_CLEAR_MASK" "$_m6"
	fi
}

# Emit the body rules for restore_marks chain (constant RHS for Linux 5.15/6.6/6.18+)
_nft_emit_restore_marks_rules() {
	_indent="$1"
	_prefix="$2"

	for _gw in $GW_ENABLED_IDS; do
		_gw_mark="$(gw_var "$_gw" FWMARK)"
		_v4="$(gw_var "$_gw" IPV4)"
		_v6="$(gw_var "$_gw" IPV6)"

		if [ -n "$_v4" ]; then
			_eff4="$(route_resolve_effective_gateway "$_gw" v4)"
			if [ "$_eff4" = "$_gw" ]; then
				printf '%s%smeta nfproto ipv4 ct mark & %s == %s meta mark set (meta mark & %s) | %s counter accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$_gw_mark"
			elif [ "$_eff4" = "direct" ]; then
				printf '%s%smeta nfproto ipv4 ct mark & %s == %s ct mark set (ct mark & %s) | %s counter accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$OPENSPLIT_DIRECT_MARK"
			else
				_em4="$(gw_var "$_eff4" FWMARK)"
				printf '%s%smeta nfproto ipv4 ct mark & %s == %s meta mark set (meta mark & %s) | %s ct mark set (ct mark & %s) | %s counter accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$_em4" "$OPENSPLIT_CLEAR_MASK" "$_em4"
			fi
		fi

		if [ -n "$_v6" ]; then
			_eff6="$(route_resolve_effective_gateway "$_gw" v6)"
			if [ "$_eff6" = "$_gw" ]; then
				printf '%s%smeta nfproto ipv6 ct mark & %s == %s meta mark set (meta mark & %s) | %s counter accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$_gw_mark"
			elif [ "$_eff6" = "direct" ]; then
				printf '%s%smeta nfproto ipv6 ct mark & %s == %s ct mark set (ct mark & %s) | %s counter accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$OPENSPLIT_DIRECT_MARK"
			else
				_em6="$(gw_var "$_eff6" FWMARK)"
				printf '%s%smeta nfproto ipv6 ct mark & %s == %s meta mark set (meta mark & %s) | %s ct mark set (ct mark & %s) | %s counter accept\n' \
					"$_indent" "$_prefix" "$OPENSPLIT_MARK_MASK" "$_gw_mark" "$OPENSPLIT_CLEAR_MASK" "$_em6" "$OPENSPLIT_CLEAR_MASK" "$_em6"
			fi
		fi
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

	# Collect per-device direct bypass entries
	_dir_macs=""
	_dir_v4s=""
	_dir_v6s=""
	_dir_suffixes=""
	for _dev_sec in $(uci_list_sections opensplit bypass_device); do
		_en="$(uci_get_bool opensplit "$_dev_sec" enabled 1)"
		[ "$_en" = "1" ] || continue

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
        ct mark set (ct mark & ${OPENSPLIT_CLEAR_MASK}) | ${OPENSPLIT_DIRECT_MARK} counter accept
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

	# --- Per-Device Direct Bypass Chain ---
	cat <<EOF

    chain bypass_devices {
        ether saddr @direct_macs jump action_direct
        ip saddr @direct_src_v4 jump action_direct
        ip6 saddr @direct_src_v6 jump action_direct
EOF
	printf '%s\n' "$_dir_suffixes" | sort -u | while IFS= read -r _suf; do
		[ -n "$_suf" ] || continue
		printf '        ip6 saddr & ::ffff:ffff:ffff:ffff == %s jump action_direct\n' "$_suf"
	done
	printf '    }\n'

	# --- Main Ingress Classification Chain ---
	cat <<EOF

    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;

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

        # 4. O(1) Fast-path for already-classified connections
        ct mark & ${OPENSPLIT_MARK_MASK} == ${OPENSPLIT_DIRECT_MARK} counter accept
        jump restore_marks

        # 5. Per-device direct bypass
        jump bypass_devices

        # 6. User split-routing rules (ascending priority)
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
					printf '        %s jump %s\n' "$_rule_line" "$_target_chain"
				else
					printf '        jump %s\n' "$_target_chain"
				fi
			done
		done
	done

	# --- 7. Default Policy ---
	printf '\n        # 7. Default policy (%s)\n' "$OPENSPLIT_DEFAULT_POLICY"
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

# Extract live packet/byte counters from table inet opensplit for state.json "stats"
nft_get_counters_json() {
	route_load_gateways

	_rules_cnt=0
	for _r in $(uci_list_sections opensplit rule); do
		[ "$(uci_get_bool opensplit "$_r" enabled 1)" = "1" ] && _rules_cnt=$((_rules_cnt + 1))
	done

	_dev_cnt=0
	for _d in $(uci_list_sections opensplit bypass_device); do
		[ "$(uci_get_bool opensplit "$_d" enabled 1)" = "1" ] && _dev_cnt=$((_dev_cnt + 1))
	done

	_tbl=""
	if command -v nft >/dev/null 2>&1; then
		_tbl="$(nft list table inet opensplit 2>/dev/null || true)"
	fi

	_dir_pkts=0
	_dir_bytes=0
	if [ -n "$_tbl" ]; then
		_dir_res="$(printf '%s\n' "$_tbl" | awk '
			/chain action_direct[ \t]*\{/ { in_c = 1; next }
			in_c && /\}/ { in_c = 0 }
			in_c && /counter packets/ {
				for (i = 1; i <= NF; i++) {
					if ($i == "packets") p += $(i+1) + 0
					if ($i == "bytes")   b += $(i+1) + 0
				}
			}
			END { printf "%.0f %.0f\n", p + 0, b + 0 }
		')"
		_dir_pkts="${_dir_res%% *}"
		_dir_bytes="${_dir_res#* }"
	fi

	_gw_pkts_json=""
	_gw_bytes_json=""
	for _gw in $GW_ENABLED_IDS; do
		_cname="$(nft_gw_chain_name "$_gw")"
		_gp=0
		_gb=0
		if [ -n "$_tbl" ]; then
			_gres="$(printf '%s\n' "$_tbl" | awk -v cn="$_cname" '
				$1 == "chain" && $2 == cn { in_c = 1; next }
				in_c && /\}/ { in_c = 0 }
				in_c && /counter packets/ {
					for (i = 1; i <= NF; i++) {
						if ($i == "packets") p += $(i+1) + 0
						if ($i == "bytes")   b += $(i+1) + 0
					}
				}
				END { printf "%.0f %.0f\n", p + 0, b + 0 }
			')"
			_gp="${_gres%% *}"
			_gb="${_gres#* }"
		fi
		_k="$(json_str "$_gw")"
		_gw_pkts_json="${_gw_pkts_json}${_gw_pkts_json:+,}${_k}:${_gp}"
		_gw_bytes_json="${_gw_bytes_json}${_gw_bytes_json:+,}${_k}:${_gb}"
	done

	printf '{"rules_count":%s,"bypass_devices_count":%s,"direct_packets":%s,"direct_bytes":%s,"gateway_packets":{%s},"gateway_bytes":{%s}}' \
		"$_rules_cnt" "$_dev_cnt" "$_dir_pkts" "$_dir_bytes" "$_gw_pkts_json" "$_gw_bytes_json"
}
