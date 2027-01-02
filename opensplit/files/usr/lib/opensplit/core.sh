#!/bin/sh
# OpenSplit core lifecycle orchestrator (POSIX sh / BusyBox ash compatible)
# Commands: start, stop, restart, reload, status, test-route, refresh-local-v6,
# apply-failover, hotplug-iface, hotplug-fw.
#
# Reference: docs/ARCHITECTURE.md §5, §6, §7, §9, §10

if [ "${_OPENSPLIT_CORE_LOADED:-0}" = "1" ] && [ "${OPENSPLIT_RELOAD_CORE:-0}" != "1" ]; then
	return 0 2>/dev/null || exit 0
fi
_OPENSPLIT_CORE_LOADED=1

. "${OPENSPLIT_LIB_DIR:-/usr/lib/opensplit}/common.sh"
. "${OPENSPLIT_LIB_DIR:-/usr/lib/opensplit}/nss.sh"
. "${OPENSPLIT_LIB_DIR:-/usr/lib/opensplit}/route.sh"
. "${OPENSPLIT_LIB_DIR:-/usr/lib/opensplit}/nft.sh"

# Optionally load geo.sh when present
if [ -r "${OPENSPLIT_LIB_DIR}/geo.sh" ]; then
	. "${OPENSPLIT_LIB_DIR}/geo.sh"
fi

# ------------------------------------------------------------------------------
# Cron Synchronization for Automatic Geo Updates
# ------------------------------------------------------------------------------

core_sync_cron() {
	_enabled="$(uci_get_bool opensplit main enabled 0)"
	_auto="$(uci_get_bool opensplit main auto_update 1)"
	_cron_expr="$(uci_get_option opensplit main auto_update_cron '30 4 * * 1')"
	_cron_file="${SYS_ROOT}/etc/crontabs/root"

	if [ "$OPENSPLIT_DRY_RUN" = "1" ]; then
		log_debug "[dry-run] Would sync cron in $_cron_file (enabled=$_enabled auto=$_auto)"
		return 0
	fi

	_existing=""
	if [ -r "$_cron_file" ]; then
		_existing="$(grep -v '# opensplit-auto-update' "$_cron_file" 2>/dev/null || true)"
	fi

	if [ "$_enabled" = "1" ] && [ "$_auto" = "1" ] && [ -n "$_cron_expr" ]; then
		_new_line="${_cron_expr} /usr/bin/opensplit update-geo --force >/dev/null 2>&1 # opensplit-auto-update"
		if [ -n "$_existing" ]; then
			printf '%s\n%s\n' "$_existing" "$_new_line" | atomic_write_stdin "$_cron_file"
		else
			printf '%s\n' "$_new_line" | atomic_write_stdin "$_cron_file"
		fi
		log_debug "Synced auto_update cron entry: $_cron_expr"
	else
		if [ -f "$_cron_file" ]; then
			if [ -n "$_existing" ]; then
				printf '%s\n' "$_existing" | atomic_write_stdin "$_cron_file"
			else
				: > "$_cron_file"
			fi
		fi
	fi

	if [ -z "$SYS_ROOT" ] && [ -x /etc/init.d/cron ]; then
		/etc/init.d/cron reload >/dev/null 2>&1 || true
	fi
	return 0
}

# ------------------------------------------------------------------------------
# Runtime State JSON Writer (ARCHITECTURE.md §9)
# ------------------------------------------------------------------------------

# Read optional per-gateway watchdog metrics from $OPENSPLIT_STATE_DIR/watchdog.state
# Format expected (key=value lines): gw_<id>_<fam>_<field>=<val>
_read_wd_metric() {
	_key="$1"
	_def="$2"
	_wfile="${OPENSPLIT_STATE_DIR}/watchdog.state"
	if [ -r "$_wfile" ]; then
		_v="$(awk -F= -v k="$_key" '$1 == k { print $2; exit }' "$_wfile" 2>/dev/null || true)"
		if [ -n "$_v" ]; then
			printf '%s\n' "$_v"
			return 0
		fi
	fi
	printf '%s\n' "$_def"
}

_core_geo_meta_json() {
	if command -v geo_get_meta_json >/dev/null 2>&1; then
		geo_get_meta_json
		return 0
	fi

	_mirror="$(uci_get_option opensplit main geo_mirror jsdelivr)"
	_dnsmasq_ok=0
	if command -v dnsmasq >/dev/null 2>&1 && dnsmasq --version 2>/dev/null | grep -q 'nftset'; then
		_dnsmasq_ok=1
	fi
	printf '{"last_updated":0,"mirror":%s,"geo_dir":%s,"dnsmasq_nftset_supported":%s,"sets":{}}' \
		"$(json_str "$_mirror")" "$(json_str "$OPENSPLIT_GEO_DIR")" "$(json_bool "$_dnsmasq_ok")"
}

_core_dns_summary_json() {
	if command -v geo_get_dns_summary_json >/dev/null 2>&1; then
		geo_get_dns_summary_json
		return 0
	fi

	_ds_en="$(uci_get_bool opensplit main dns_split 1)"
	printf '{"enabled":%s,"default_mode":"direct","default_gateway":"","default_server":"","direct_servers":[],"conf_file":""}' \
		"$(json_bool "$_ds_en")"
}

core_is_running() {
	if [ -f "${OPENSPLIT_STATE_DIR}/running" ]; then
		_rval="$(cat "${OPENSPLIT_STATE_DIR}/running" 2>/dev/null | tr -d ' \t\r\n')"
		[ "$_rval" = "1" ] && return 0
	fi
	if nft_table_exists; then
		return 0
	fi
	return 1
}

core_write_state_json() {
	_run_override="${1:-}"
	ensure_dir "$OPENSPLIT_STATE_DIR"
	route_load_gateways

	_enabled="$(uci_get_bool opensplit main enabled 0)"
	_running=0
	if [ -n "$_run_override" ]; then
		_running="$_run_override"
	elif core_is_running; then
		_running=1
	fi

	_now="$(now_epoch)"
	_started="$_now"
	if [ -r "${OPENSPLIT_STATE_DIR}/started_at" ]; then
		_s_read="$(cat "${OPENSPLIT_STATE_DIR}/started_at" 2>/dev/null | tr -dc '0-9')"
		is_valid_uint "$_s_read" && _started="$_s_read"
	fi

	_pid=0
	if [ -r "${OPENSPLIT_STATE_DIR}/watchdog.pid" ]; then
		_p_read="$(cat "${OPENSPLIT_STATE_DIR}/watchdog.pid" 2>/dev/null | tr -dc '0-9')"
		is_valid_uint "$_p_read" && _pid="$_p_read"
	fi

	# Determine active_default_policy (reflects failover if default_policy is a gateway)
	_active_def="$OPENSPLIT_DEFAULT_POLICY"
	if [ "$OPENSPLIT_DEFAULT_POLICY" != "direct" ]; then
		_eff_d4="$(route_resolve_effective_gateway "$OPENSPLIT_DEFAULT_POLICY" v4)"
		_eff_d6="$(route_resolve_effective_gateway "$OPENSPLIT_DEFAULT_POLICY" v6)"
		if [ "$_eff_d4" != "direct" ]; then
			_active_def="$_eff_d4"
		elif [ "$_eff_d6" != "direct" ]; then
			_active_def="$_eff_d6"
		else
			_active_def="direct"
		fi
	fi

	_nss_json="$(nss_get_summary_json)"
	_geo_json="$(_core_geo_meta_json)"
	_dns_json="$(_core_dns_summary_json)"
	_stats_json="$(nft_get_counters_json "$_running")"

	# LAN IPv6 prefixes array
	_pd_json=""
	for _pd in $(route_collect_lan_ipv6_prefixes); do
		_pd_json="${_pd_json}${_pd_json:+,}$(json_str "$_pd")"
	done

	# Gateways object (source watchdog.state once to avoid 12 awk forks per gateway)
	if [ -r "${OPENSPLIT_STATE_DIR}/watchdog.state" ]; then
		. "${OPENSPLIT_STATE_DIR}/watchdog.state" 2>/dev/null || true
	fi
	_gws_json=""
	for _gw in $GW_IDS; do
		_g_name="$(gw_var "$_gw" NAME)"
		_g_en="$(gw_var "$_gw" ENABLED)"
		_g_dev="$(gw_var "$_gw" IFACE_DEV)"
		_g_topo="$(gw_var "$_gw" TOPOLOGY)"
		_g_v4="$(gw_var "$_gw" IPV4)"
		_g_v6="$(gw_var "$_gw" IPV6)"
		_g_v6_auto="$(gw_var "$_gw" IPV6_AUTO)"
		_g_mac="$(gw_var "$_gw" MAC)"
		_g_tab="$(gw_var "$_gw" RT_TABLE)"
		_g_mark="$(gw_var "$_gw" FWMARK)"
		_g_prio="$(gw_var "$_gw" PRIORITY)"
		_g_fb="$(gw_var "$_gw" FALLBACK)"
		_g_dns="$(gw_var "$_gw" DNS_SERVER)"

		_v4_cfg=0; _v4_st="disabled"
		if [ -n "$_g_v4" ]; then
			_v4_cfg=1
			_v4_st="$(route_get_gw_status "$_gw" v4)"
		fi
		_v6_cfg=0; _v6_st="disabled"
		if [ -n "$_g_v6" ]; then
			_v6_cfg=1
			_v6_st="$(route_get_gw_status "$_gw" v6)"
		fi

		# Aggregate gateway status (ARCHITECTURE.md §9)
		if [ "$_g_en" != "1" ]; then
			_agg="disabled"
		elif [ "$_v4_cfg" = "1" ] && [ "$_v6_cfg" = "1" ]; then
			if [ "$_v4_st" = "up" ] && [ "$_v6_st" = "up" ]; then
				_agg="up"
			elif [ "$_v4_st" = "down" ] && [ "$_v6_st" = "down" ]; then
				_agg="down"
			else
				_agg="degraded"
			fi
		elif [ "$_v4_cfg" = "1" ]; then
			_agg="$_v4_st"
		elif [ "$_v6_cfg" = "1" ]; then
			_agg="$_v6_st"
		else
			_agg="down"
		fi

		eval "_v4_lat=\${gw_${_gw}_v4_latency_ms:-0}"
		eval "_v4_cf=\${gw_${_gw}_v4_consecutive_fails:-0}"
		eval "_v4_co=\${gw_${_gw}_v4_consecutive_ok:-0}"
		eval "_v4_lc=\${gw_${_gw}_v4_last_check:-$_now}"
		eval "_v4_lch=\${gw_${_gw}_v4_last_change:-$_started}"
		eval "_v4_fc=\${gw_${_gw}_v4_failover_count:-0}"

		eval "_v6_lat=\${gw_${_gw}_v6_latency_ms:-0}"
		eval "_v6_cf=\${gw_${_gw}_v6_consecutive_fails:-0}"
		eval "_v6_co=\${gw_${_gw}_v6_consecutive_ok:-0}"
		eval "_v6_lc=\${gw_${_gw}_v6_last_check:-$_now}"
		eval "_v6_lch=\${gw_${_gw}_v6_last_change:-$_started}"
		eval "_v6_fc=\${gw_${_gw}_v6_failover_count:-0}"

		_gw_obj="$(printf '%s:{"name":%s,"enabled":%s,"iface":%s,"topology":%s,"ipv4":%s,"ipv6":%s,"ipv6_auto":%s,"mac":%s,"dns_server":%s,"rt_table":%s,"fwmark":%s,"priority":%s,"fallback_gateway":%s,"status":%s,"v4":{"configured":%s,"status":%s,"latency_ms":%s,"consecutive_fails":%s,"consecutive_ok":%s,"last_check":%s,"last_change":%s,"failover_count":%s},"v6":{"configured":%s,"status":%s,"latency_ms":%s,"consecutive_fails":%s,"consecutive_ok":%s,"last_check":%s,"last_change":%s,"failover_count":%s}}' \
			"$(json_str "$_gw")" \
			"$(json_str "$_g_name")" \
			"$(json_bool "$_g_en")" \
			"$(json_str "$_g_dev")" \
			"$(json_str "$_g_topo")" \
			"$(json_str "$_g_v4")" \
			"$(json_str "$_g_v6")" \
			"$(json_bool "$_g_v6_auto")" \
			"$(json_str "$_g_mac")" \
			"$(json_str "$_g_dns")" \
			"${_g_tab:-0}" \
			"$(json_str "$_g_mark")" \
			"${_g_prio:-100}" \
			"$(json_str "$_g_fb")" \
			"$(json_str "$_agg")" \
			"$(json_bool "$_v4_cfg")" \
			"$(json_str "$_v4_st")" \
			"$_v4_lat" "$_v4_cf" "$_v4_co" "$_v4_lc" "$_v4_lch" "$_v4_fc" \
			"$(json_bool "$_v6_cfg")" \
			"$(json_str "$_v6_st")" \
			"$_v6_lat" "$_v6_cf" "$_v6_co" "$_v6_lc" "$_v6_lch" "$_v6_fc")"

		_gws_json="${_gws_json}${_gws_json:+,}${_gw_obj}"
	done

	_state_json="$(printf '{"schema_version":1,"running":%s,"enabled":%s,"pid":%s,"started_at":%s,"updated_at":%s,"default_policy":%s,"active_default_policy":%s,"mark_mask":%s,"direct_mark":%s,"nss":%s,"geo":%s,"dns":%s,"lan_ipv6_prefixes":[%s],"gateways":{%s},"stats":%s}\n' \
		"$(json_bool "$_running")" \
		"$(json_bool "$_enabled")" \
		"$_pid" \
		"$_started" \
		"$_now" \
		"$(json_str "$OPENSPLIT_DEFAULT_POLICY")" \
		"$(json_str "$_active_def")" \
		"$(json_str "$OPENSPLIT_MARK_MASK")" \
		"$(json_str "$OPENSPLIT_DIRECT_MARK")" \
		"$_nss_json" \
		"$_geo_json" \
		"$_dns_json" \
		"$_pd_json" \
		"$_gws_json" \
		"$_stats_json")"

	printf '%s\n' "$_state_json" | atomic_write_stdin "${OPENSPLIT_STATE_DIR}/state.json"
	printf '%s\n' "$_state_json"
}

# ------------------------------------------------------------------------------
# Lifecycle Commands: start / stop / restart / reload
# ------------------------------------------------------------------------------

# Enable kernel conntrack flow accounting live so hardware/software offloaded
# flows (PPE/NSS flowtable & ECM) report accurate packet/byte counters.
# Never modifies fw4 or /etc/sysctl.d/90-opensplit.conf.
_core_enable_conntrack_acct() {
	if [ "$OPENSPLIT_DRY_RUN" = "1" ] || [ -n "$SYS_ROOT" ]; then
		return 0
	fi
	_acct_proc="/proc/sys/net/netfilter/nf_conntrack_acct"
	if [ -r "$_acct_proc" ]; then
		_cur_acct="$(cat "$_acct_proc" 2>/dev/null | tr -d ' \t\r\n' || true)"
		if [ "$_cur_acct" != "1" ]; then
			if command -v sysctl >/dev/null 2>&1; then
				sysctl -w net.netfilter.nf_conntrack_acct=1 >/dev/null 2>&1 || true
			elif [ -w "$_acct_proc" ]; then
				printf '1\n' > "$_acct_proc" 2>/dev/null || true
			fi
		fi
	fi
	return 0
}

core_start() {
	opensplit_load_log_level
	opensplit_load_geo_dir
	ensure_dir "$OPENSPLIT_STATE_DIR"

	_enabled="$(uci_get_bool opensplit main enabled 0)"
	if [ "$_enabled" != "1" ]; then
		log_info "OpenSplit is disabled in UCI (global.main.enabled=0); not starting"
		atomic_write_file "${OPENSPLIT_STATE_DIR}/running" "0
"
		core_write_state_json 0 >/dev/null
		return 0
	fi

	if ! opensplit_lock core 15; then
		log_error "Could not acquire OpenSplit core lock"
		return 1
	fi

	log_info "Starting OpenSplit v${OPENSPLIT_VERSION}..."

	# 1. Ensure Geo files exist (non-fatal if offline/empty)
	if command -v geo_ensure_files >/dev/null 2>&1; then
		geo_ensure_files || log_warn "geo_ensure_files reported warnings; continuing"
	fi

	# 2. Setup policy routes & ip rules (populates GW_* and SINGLE_ARM_DEVS)
	route_setup_all

	# 3. Manage single-arm sysctls ONLY when single-arm gateways are active
	nss_apply_single_arm_sysctls $SINGLE_ARM_DEVS

	# 3b. Enable live conntrack flow accounting for accurate offloaded traffic counters
	_core_enable_conntrack_acct

	# 4. Atomically create table inet opensplit BEFORE dnsmasq nftset config (ARCHITECTURE.md §6.3)
	if ! nft_apply_full; then
		log_error "Aborting OpenSplit start because nftables ruleset failed to load"
		opensplit_unlock core
		return 1
	fi

	# 4b. Seed cumulative conntrack accounting baseline from this start
	nft_reset_traffic_acct seed

	# 4c. Flush any stale proxy-marked flows belonging to bypass_devices
	nss_defunct_bypass_devices "$OPENSPLIT_MARK_MASK" || true

	# 5. Generate dnsmasq-full nftset drop-in and reload dnsmasq
	if command -v geo_generate_dnsmasq_conf >/dev/null 2>&1; then
		geo_generate_dnsmasq_conf 1 || log_warn "dnsmasq nftset config generation reported warnings"
	fi

	# 6. Sync auto-update cron entry
	core_sync_cron

	# 7. Record runtime state
	atomic_write_file "${OPENSPLIT_STATE_DIR}/started_at" "$(now_epoch)
"
	atomic_write_file "${OPENSPLIT_STATE_DIR}/running" "1
"
	core_write_state_json 1 >/dev/null

	opensplit_unlock core
	log_info "OpenSplit started successfully (table inet opensplit active)"
	return 0
}

core_stop() {
	opensplit_load_log_level
	ensure_dir "$OPENSPLIT_STATE_DIR"

	if ! opensplit_lock core 15; then
		log_error "Could not acquire OpenSplit core lock for stop"
		return 1
	fi

	log_info "Stopping OpenSplit (preserving fw4 & NSS/Wi-Fi)..."

	# 1. Remove dnsmasq drop-in before deleting nft sets
	if command -v geo_remove_dnsmasq_conf >/dev/null 2>&1; then
		geo_remove_dnsmasq_conf 1 || true
	fi

	# 2. Delete ONLY table inet opensplit and reset cumulative traffic state
	nft_teardown
	nft_reset_traffic_acct clear

	# 3. Clean OpenSplit ip rules (800..849, 900..999) and gateway routing tables
	route_load_gateways >/dev/null 2>&1 || true
	for _gw in ${GW_ENABLED_IDS:-}; do
		_gm="$(gw_var "$_gw" FWMARK 2>/dev/null || true)"
		if [ -n "$_gm" ]; then
			nss_defunct_gateway v4 "$_gm" "$OPENSPLIT_MARK_MASK" || true
			nss_defunct_gateway v6 "$_gm" "$OPENSPLIT_MARK_MASK" || true
		fi
	done
	route_teardown_all

	# 4. Remove /etc/sysctl.d/90-opensplit.conf
	nss_cleanup_single_arm_sysctls

	# 5. Mark stopped and update state.json
	atomic_write_file "${OPENSPLIT_STATE_DIR}/running" "0
"
	core_write_state_json 0 >/dev/null

	opensplit_unlock core
	log_info "OpenSplit stopped cleanly"
	return 0
}

core_restart() {
	core_stop
	core_start
}

core_reload() {
	opensplit_load_log_level
	opensplit_load_geo_dir
	_enabled="$(uci_get_bool opensplit main enabled 0)"
	if [ "$_enabled" != "1" ]; then
		log_info "OpenSplit disabled in UCI on reload; stopping service"
		core_stop
		core_sync_cron
		return 0
	fi

	if ! opensplit_lock core 15; then
		log_error "Could not acquire OpenSplit core lock for reload"
		return 1
	fi

	log_info "Atomically reloading OpenSplit configuration..."

	if command -v geo_ensure_files >/dev/null 2>&1; then
		geo_ensure_files || log_warn "geo_ensure_files reported warnings during reload"
	fi

	route_setup_all
	nss_apply_single_arm_sysctls $SINGLE_ARM_DEVS
	_core_enable_conntrack_acct

	if ! nft_apply_full; then
		log_error "Atomic nftables reload failed"
		opensplit_unlock core
		return 1
	fi

	if [ ! -f "${OPENSPLIT_STATE_DIR}/conntrack_acct.state" ]; then
		nft_reset_traffic_acct seed
	fi

	# Flush stale proxy-marked conntrack/PPE flows for bypass_devices
	nss_defunct_bypass_devices "$OPENSPLIT_MARK_MASK" || true

	if command -v geo_generate_dnsmasq_conf >/dev/null 2>&1; then
		geo_generate_dnsmasq_conf 1 || log_warn "dnsmasq nftset reload reported warnings"
	fi

	core_sync_cron

	if [ ! -f "${OPENSPLIT_STATE_DIR}/started_at" ]; then
		atomic_write_file "${OPENSPLIT_STATE_DIR}/started_at" "$(now_epoch)
"
	fi
	atomic_write_file "${OPENSPLIT_STATE_DIR}/running" "1
"
	core_write_state_json 1 >/dev/null

	opensplit_unlock core
	log_info "OpenSplit reloaded cleanly"
	return 0
}

# ------------------------------------------------------------------------------
# Fast Atomic Failover / Failback Hook (ARCHITECTURE.md §5.2 & §7.3)
# Usage: core_apply_failover <gw_id> <v4|v6> <up|down> [effective_target]
# ------------------------------------------------------------------------------

core_apply_failover() {
	_gw_id="$1"
	_fam="$2"
	_new_state="$3"
	# Optional 4th argument accepted for compatibility with watchdog.sh
	_eff_hint="${4:-}"

	if ! is_valid_gw_id "$_gw_id"; then
		log_error "core_apply_failover: invalid gw_id '$_gw_id'"
		return 1
	fi
	case "$_fam" in
		v4|v6) ;;
		*) log_error "core_apply_failover: invalid family '$_fam'"; return 1 ;;
	esac
	case "$_new_state" in
		up|down) ;;
		*) log_error "core_apply_failover: invalid state '$_new_state'"; return 1 ;;
	esac

	if ! opensplit_lock failover 10; then
		log_error "core_apply_failover: failed to acquire failover lock"
		return 1
	fi

	route_load_gateways
	route_set_gw_status "$_gw_id" "$_fam" "$_new_state"

	_gw_mark="$(gw_var "$_gw_id" FWMARK)"
	_defunct_fo="$(uci_get_bool opensplit main defunct_on_failover 1)"
	_defunct_fb="$(uci_get_bool opensplit main defunct_on_failback 0)"

	if [ "$_new_state" = "down" ]; then
		log_warn "Failover triggered: gateway=${_gw_id} family=${_fam} -> down (effective=${_eff_hint:-$(route_resolve_effective_gateway "$_gw_id" "$_fam")})"
		# Strict ordering (ARCHITECTURE.md §5.2):
		# 1. Remove ip rule for this gateway/family
		route_disable_gateway_family "$_gw_id" "$_fam"
		# 2. Atomically swap ONLY mark_gw_* and restore_marks chains (never flush Geo sets)
		nft_apply_failover
		# 3. Flush only stale connections marked with this gateway's fwmark
		if [ "$_defunct_fo" = "1" ] && [ -n "$_gw_mark" ]; then
			nss_defunct_gateway "$_fam" "$_gw_mark" "$OPENSPLIT_MARK_MASK"
		fi
	else
		log_info "Failback triggered: gateway=${_gw_id} family=${_fam} -> up"
		# Strict ordering (ARCHITECTURE.md §5.2):
		# 1. Restore default route and ip rule FIRST (prevent race blackhole)
		route_enable_gateway_family "$_gw_id" "$_fam"
		# 2. Atomically restore mark_gw_* and restore_marks chains
		nft_apply_failover
		# 3. Gentle failback by default; only defunct if explicitly opted in
		if [ "$_defunct_fb" = "1" ] && [ -n "$_gw_mark" ]; then
			nss_defunct_gateway "$_fam" "$_gw_mark" "$OPENSPLIT_MARK_MASK"
		fi
	fi

	# Sync DNS split-routing upstream targets with new failover state
	if command -v geo_generate_dns_conf >/dev/null 2>&1; then
		geo_generate_dns_conf 1 || log_warn "DNS split-routing update reported warnings during failover"
	fi

	core_write_state_json >/dev/null
	opensplit_unlock failover
	return 0
}

# ------------------------------------------------------------------------------
# Hotplug & IPv6 PD Refresh Handlers
# ------------------------------------------------------------------------------

core_refresh_local_v6() {
	opensplit_load_log_level
	if ! core_is_running; then
		return 0
	fi
	nft_refresh_local_v6
	route_verify_routes
	if [ "${ROUTE_AUTO_V6_CHANGED:-0}" = "1" ]; then
		nft_apply_full || log_warn "Failed to refresh nftables after auto-resolved gateway IPv6 update"
	fi
	core_write_state_json >/dev/null
	return 0
}

core_hotplug_iface() {
	_action="$1"
	_iface="$2"
	opensplit_load_log_level

	_enabled="$(uci_get_bool opensplit main enabled 0)"
	[ "$_enabled" = "1" ] || return 0
	core_is_running || return 0

	case "$_action" in
		ifup|ifupdate) ;;
		*) return 0 ;;
	esac

	log_info "Hotplug iface event: action=${_action} iface=${_iface}; refreshing LAN IPv6 PD, gateway routes & DNS split"
	core_refresh_local_v6
	if command -v geo_generate_dns_conf >/dev/null 2>&1; then
		geo_generate_dns_conf 1 || true
	fi
	return 0
}

core_hotplug_fw() {
	opensplit_load_log_level
	_enabled="$(uci_get_bool opensplit main enabled 0)"
	[ "$_enabled" = "1" ] || return 0

	log_info "Hotplug firewall event: verifying table inet opensplit isolation (never modifying fw4)"
	if ! nft_table_exists; then
		log_warn "table inet opensplit missing after firewall reload; restoring atomically"
		route_load_gateways
		nss_apply_single_arm_sysctls $SINGLE_ARM_DEVS
		nft_apply_full
		if command -v geo_generate_dnsmasq_conf >/dev/null 2>&1; then
			geo_generate_dnsmasq_conf 1 || true
		fi
	fi
	core_write_state_json >/dev/null
	return 0
}

# ------------------------------------------------------------------------------
# Status Command (Text & --json)
# ------------------------------------------------------------------------------

core_status() {
	opensplit_load_log_level
	if [ "${1:-}" = "--json" ]; then
		core_write_state_json
		return 0
	fi

	# Refresh state and display clean human-readable output
	core_write_state_json >/dev/null
	route_load_gateways

	_enabled="$(uci_get_bool opensplit main enabled 0)"
	_running="stopped"
	core_is_running && _running="running"
	_stack="$(nss_detect_stack)"
	_wifi="$(nss_is_wifi_nss_active "$_stack")"
	_hwf="$(nss_get_hw_offload_flows "$_stack")"

	printf 'OpenSplit v%s Status\n' "$OPENSPLIT_VERSION"
	printf '====================\n'
	printf 'Service        : %s (enabled=%s)\n' "$_running" "$_enabled"
	printf 'Default Policy : %s\n' "$OPENSPLIT_DEFAULT_POLICY"
	printf 'Mark Mask      : %s (direct=%s)\n' "$OPENSPLIT_MARK_MASK" "$OPENSPLIT_DIRECT_MARK"
	printf 'LAN Interfaces : %s\n' "$OPENSPLIT_LAN_DEVS"
	printf 'Geo Directory  : %s\n' "$OPENSPLIT_GEO_DIR"
	printf 'DNS Split      : %s\n' "$(json_bool "${OPENSPLIT_DNS_SPLIT:-1}")"
	printf 'Offload Stack  : %s (wifi_nss=%s, hw_flows=%s)\n' "$_stack" "$(json_bool "$_wifi")" "$_hwf"

	_pds="$(route_collect_lan_ipv6_prefixes)"
	if [ -n "$_pds" ]; then
		printf 'LAN IPv6 PDs   : %s\n' "$(echo $_pds)"
	fi

	printf '\nGateways:\n'
	for _gw in $GW_IDS; do
		_en="$(gw_var "$_gw" ENABLED)"
		_v4="$(gw_var "$_gw" IPV4)"
		_v6="$(gw_var "$_gw" IPV6)"
		_v6_auto="$(gw_var "$_gw" IPV6_AUTO)"
		_s4="n/a"; [ -n "$_v4" ] && _s4="$(route_get_gw_status "$_gw" v4)"
		_s6="n/a"; [ -n "$_v6" ] && _s6="$(route_get_gw_status "$_gw" v6)"
		_v6_disp="${_v6:-none}"
		if [ "$_v6_auto" = "1" ]; then
			if [ -n "$_v6" ]; then
				_v6_disp="${_v6}[auto]"
			else
				_v6_disp="auto:unresolved"
			fi
		fi
		printf '  %-12s enabled=%s topo=%-10s dev=%-8s table=%-3s mark=%s v4=%s(%s) v6=%s(%s)\n' \
			"$_gw" "$_en" "$(gw_var "$_gw" TOPOLOGY)" "$(gw_var "$_gw" IFACE_DEV)" \
			"$(gw_var "$_gw" RT_TABLE)" "$(gw_var "$_gw" FWMARK)" \
			"${_v4:-none}" "$_s4" "$_v6_disp" "$_s6"
	done
	return 0
}

# ------------------------------------------------------------------------------
# Route Simulator (`opensplit test-route ...`, ARCHITECTURE.md §10.1)
# ------------------------------------------------------------------------------

# Check if IPv4 address ($1) matches IPv4 or CIDR ($2)
_ipv4_in_cidr() {
	awk -v ip="$1" -v cidr="$2" 'BEGIN {
		n = split(cidr, c, "/")
		net = c[1]
		mask = (n == 2) ? (c[2] + 0) : 32
		if (mask < 0 || mask > 32) exit 1
		if (split(ip, a, ".") != 4 || split(net, b, ".") != 4) exit 1
		v1 = ((a[1]*256 + a[2])*256 + a[3])*256 + a[4]
		v2 = ((b[1]*256 + b[2])*256 + b[3])*256 + b[4]
		if (mask == 0) exit 0
		shift = 32 - mask
		div = 1
		for (i = 0; i < shift; i++) div *= 2
		if (int(v1 / div) == int(v2 / div)) exit 0
		exit 1
	}'
}

# Check if IPv6 address ($1) matches IPv6 or CIDR ($2)
_ipv6_in_cidr() {
	awk -v ip="$1" -v cidr="$2" '
	function expand_v6(addr, arr,    pos, left, right, nl, nr, nz, i, idx, gl, gr, g, h, j, c, d, v) {
		addr = tolower(addr)
		pos = index(addr, "::")
		if (pos > 0) {
			left = substr(addr, 1, pos - 1)
			right = substr(addr, pos + 2)
			nl = (left != "") ? split(left, gl, ":") : 0
			nr = (right != "") ? split(right, gr, ":") : 0
			nz = 8 - nl - nr
			if (nz < 1) return 0
			idx = 1
			for (i = 1; i <= nl; i++) g[idx++] = gl[i]
			for (i = 1; i <= nz; i++) g[idx++] = "0"
			for (i = 1; i <= nr; i++) g[idx++] = gr[i]
		} else {
			if (split(addr, g, ":") != 8) return 0
		}
		for (i = 1; i <= 8; i++) {
			h = g[i]; v = 0
			for (j = 1; j <= length(h); j++) {
				c = substr(h, j, 1)
				d = index("0123456789abcdef", c) - 1
				if (d < 0) return 0
				v = v * 16 + d
			}
			arr[i] = v
		}
		return 1
	}
	BEGIN {
		n = split(cidr, c, "/")
		net = c[1]
		plen = (n == 2) ? (c[2] + 0) : 128
		if (plen < 0 || plen > 128) exit 1
		if (!expand_v6(ip, a) || !expand_v6(net, b)) exit 1
		rem = plen
		for (i = 1; i <= 8; i++) {
			if (rem >= 16) {
				if (a[i] != b[i]) exit 1
				rem -= 16
			} else if (rem > 0) {
				shift = 16 - rem
				div = 1
				for (k = 0; k < shift; k++) div *= 2
				if (int(a[i] / div) != int(b[i] / div)) exit 1
				rem = 0
			} else {
				break
			}
		}
		exit 0
	}'
}

# Check if IPv6 address ($1) has matching 64-bit Interface Identifier suffix ($2)
_ipv6_matches_suffix() {
	awk -v ip="$1" -v suf="$2" '
	function expand_v6(addr, arr,    pos, left, right, nl, nr, nz, i, idx, gl, gr, g, h, j, c, d, v) {
		addr = tolower(addr)
		pos = index(addr, "::")
		if (pos > 0) {
			left = substr(addr, 1, pos - 1)
			right = substr(addr, pos + 2)
			nl = (left != "") ? split(left, gl, ":") : 0
			nr = (right != "") ? split(right, gr, ":") : 0
			nz = 8 - nl - nr
			if (nz < 1) return 0
			idx = 1
			for (i = 1; i <= nl; i++) g[idx++] = gl[i]
			for (i = 1; i <= nz; i++) g[idx++] = "0"
			for (i = 1; i <= nr; i++) g[idx++] = gr[i]
		} else {
			if (split(addr, g, ":") != 8) return 0
		}
		for (i = 1; i <= 8; i++) {
			h = g[i]; v = 0
			for (j = 1; j <= length(h); j++) {
				c = substr(h, j, 1)
				d = index("0123456789abcdef", c) - 1
				if (d < 0) return 0
				v = v * 16 + d
			}
			arr[i] = v
		}
		return 1
	}
	BEGIN {
		if (!expand_v6(ip, a) || !expand_v6(suf, b)) exit 1
		for (i = 5; i <= 8; i++) {
			if (a[i] != b[i]) exit 1
		}
		exit 0
	}'
}

# Check if a CIDR file contains an entry matching IP ($1) for family ($2: v4|v6)
_ip_in_cidr_file() {
	_ip="$1"
	_fam="$2"
	_file="$3"
	[ -r "$_file" ] && [ -s "$_file" ] || return 1

	if [ "$_fam" = "v4" ]; then
		awk -v ip="$_ip" '
		BEGIN {
			split(ip, a, ".")
			v1 = ((a[1]*256 + a[2])*256 + a[3])*256 + a[4]
			p2[0] = 1
			for (i = 1; i <= 32; i++) p2[i] = p2[i-1] * 2
		}
		{
			gsub(/\r/, "")
			if ($0 == "" || substr($0, 1, 1) == "#") next
			n = split($0, c, "/")
			mask = (n == 2) ? (c[2] + 0) : 32
			if (split(c[1], b, ".") != 4) next
			v2 = ((b[1]*256 + b[2])*256 + b[3])*256 + b[4]
			div = p2[32 - mask]
			if (mask == 0 || int(v1 / div) == int(v2 / div)) { found = 1; exit 0 }
		}
		END { exit (found ? 0 : 1) }
		' "$_file"
	else
		while IFS= read -r _line; do
			case "$_line" in
				""|\#*) continue ;;
			esac
			if _ipv6_in_cidr "$_ip" "$_line"; then
				return 0
			fi
		done < "$_file"
		return 1
	fi
}

# Check if domain ($1) matches suffix ($2) (exact or subdomain)
_domain_matches_suffix() {
	_d="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
	_s="$(printf '%s' "$2" | tr 'A-Z' 'a-z')"
	if [ "$_d" = "$_s" ]; then
		return 0
	fi
	case "$_d" in
		*".${_s}") return 0 ;;
	esac
	return 1
}

# Check if domain ($1) matches any suffix in file ($2)
_domain_in_file() {
	_d="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
	_file="$2"
	[ -r "$_file" ] && [ -s "$_file" ] || return 1
	awk -v dom="$_d" '
	{
		gsub(/\r/, "")
		s = tolower($0)
		if (s == "" || substr(s, 1, 1) == "#") next
		if (dom == s) { found = 1; exit 0 }
		suf = "." s
		if (length(dom) > length(suf) && substr(dom, length(dom) - length(suf) + 1) == suf) {
			found = 1; exit 0
		}
	}
	END { exit (found ? 0 : 1) }
	' "$_file"
}

# Check if port ($1) matches comma-separated port/range specs ($2)
_port_in_specs() {
	_p="$1"
	_specs="$2"
	awk -v p="$_p" -v specs="$_specs" 'BEGIN {
		n = split(specs, a, /[ \t,]+/)
		for (i = 1; i <= n; i++) {
			if (a[i] == "") continue
			if (a[i] ~ /^[0-9]+-[0-9]+$/) {
				split(a[i], r, "-")
				if (p + 0 >= r[1] + 0 && p + 0 <= r[2] + 0) exit 0
			} else if (a[i] + 0 == p + 0) {
				exit 0
			}
		}
		exit 1
	}'
}

core_test_route() {
	_target=""
	_src_ip=""
	_src_mac=""
	_port=0
	_proto="tcp"
	_json=0

	while [ "$#" -gt 0 ]; do
		case "$1" in
			--src-ip)
				shift; _src_ip="${1:-}" ;;
			--src-mac)
				shift; _src_mac="${1:-}" ;;
			--port)
				shift; _port="${1:-0}" ;;
			--proto)
				shift; _proto="${1:-tcp}" ;;
			--json)
				_json=1 ;;
			-*)
				log_error "test-route: unknown option '$1'"
				return 1
				;;
			*)
				if [ -z "$_target" ]; then
					_target="$1"
				fi
				;;
		esac
		shift
	done

	if [ -z "$_target" ]; then
		log_error "test-route: target IP or domain is required"
		return 1
	fi

	# Strict validation against command injection
	_is_domain=0
	_resolved_ip=""
	_family=""
	_fam_short=""

	if is_valid_ipv4 "$_target"; then
		_resolved_ip="$_target"
		_family="ipv4"
		_fam_short="v4"
	elif is_valid_ipv6 "$_target"; then
		_resolved_ip="$_target"
		_family="ipv6"
		_fam_short="v6"
	elif is_valid_domain "$_target"; then
		_is_domain=1
		# Attempt DNS resolution via getent or nslookup if available
		if command -v getent >/dev/null 2>&1; then
			_resolved_ip="$(getent ahosts "$_target" 2>/dev/null | awk '{print $1; exit}' || true)"
		fi
		if [ -z "$_resolved_ip" ] && command -v nslookup >/dev/null 2>&1; then
			_resolved_ip="$(nslookup "$_target" 2>/dev/null | awk '/^Address/ && NR > 2 { print $2; exit }' || true)"
		fi
		if is_valid_ipv6 "$_resolved_ip"; then
			_family="ipv6"
			_fam_short="v6"
		else
			_family="ipv4"
			_fam_short="v4"
			is_valid_ipv4 "$_resolved_ip" || _resolved_ip=""
		fi
	else
		log_error "test-route: invalid target '$_target' (must be valid IPv4, IPv6, or domain)"
		return 1
	fi

	if [ -n "$_src_ip" ] && ! is_valid_ipv4 "$_src_ip" && ! is_valid_ipv6 "$_src_ip"; then
		log_error "test-route: invalid --src-ip '$_src_ip'"
		return 1
	fi
	if [ -n "$_src_mac" ]; then
		if ! is_valid_mac "$_src_mac"; then
			log_error "test-route: invalid --src-mac '$_src_mac'"
			return 1
		fi
		_src_mac="$(normalize_mac "$_src_mac")"
	fi
	if ! is_valid_uint "$_port" || [ "$_port" -gt 65535 ]; then
		log_error "test-route: invalid --port '$_port'"
		return 1
	fi
	case "$_proto" in
		tcp|udp|icmp|all) ;;
		*) log_error "test-route: invalid --proto '$_proto'"; return 1 ;;
	esac

	route_load_gateways

	_matched_stage=""
	_matched_rule=""
	_cfg_action="direct"
	_cfg_gw=""

	# Stage 1: Anti-loop (gateway source MAC / IPv4 / IPv6)
	for _gw in $GW_ENABLED_IDS; do
		_gm="$(gw_var "$_gw" MAC)"
		_g4="$(gw_var "$_gw" IPV4)"
		_g6="$(gw_var "$_gw" IPV6)"
		if [ -n "$_src_mac" ] && [ "$_src_mac" = "$_gm" ]; then
			_matched_stage="anti_loop"; _matched_rule="$_gw"; _cfg_action="direct"; break
		fi
		if [ -n "$_src_ip" ] && { [ "$_src_ip" = "$_g4" ] || [ "$_src_ip" = "$_g6" ]; }; then
			_matched_stage="anti_loop"; _matched_rule="$_gw"; _cfg_action="direct"; break
		fi
	done

	# Stage 2: Local / Reserved / LAN IPv6 PD
	if [ -z "$_matched_stage" ] && [ -n "$_resolved_ip" ]; then
		if [ "$_fam_short" = "v4" ]; then
			for _lc in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
				if _ipv4_in_cidr "$_resolved_ip" "$_lc"; then
					_matched_stage="local_reserved"; _matched_rule="local_v4"; _cfg_action="direct"; break
				fi
			done
		else
			_local6_list="::/128 ::1/128 64:ff9b::/96 100::/64 2001:db8::/32 fc00::/7 fe80::/10 ff00::/8 $(route_collect_lan_ipv6_prefixes)"
			for _lc in $_local6_list; do
				if _ipv6_in_cidr "$_resolved_ip" "$_lc"; then
					_matched_stage="local_reserved"; _matched_rule="local_v6"; _cfg_action="direct"; break
				fi
			done
		fi
	fi

	# Stage 3: Per-device policy (direct bypass or forced gateway)
	if [ -z "$_matched_stage" ] && { [ -n "$_src_mac" ] || [ -n "$_src_ip" ]; }; then
		for _dsec in $(uci_list_sections opensplit bypass_device); do
			[ "$(uci_get_bool opensplit "$_dsec" enabled 1)" = "1" ] || continue
			_d_act="$(uci_get_option opensplit "$_dsec" action direct)"
			_d_gw="$(uci_get_option opensplit "$_dsec" gateway "")"
			if [ "$_d_act" = "gateway" ] && { [ -z "$_d_gw" ] || [ "$(gw_var "$_d_gw" ENABLED)" != "1" ]; }; then
				continue
			fi
			_dm="$(uci_get_option opensplit "$_dsec" mac "")"
			_d4="$(uci_get_option opensplit "$_dsec" ipv4 "")"
			_d6="$(uci_get_option opensplit "$_dsec" ipv6 "")"
			_dsuf="$(uci_get_option opensplit "$_dsec" ipv6_suffix "")"

			_dev_hit=0
			if [ -n "$_src_mac" ] && [ -n "$_dm" ] && [ "$_src_mac" = "$(normalize_mac "$_dm")" ]; then
				_dev_hit=1
			elif [ -n "$_src_ip" ] && is_valid_ipv4 "$_src_ip" && [ -n "$_d4" ] && _ipv4_in_cidr "$_src_ip" "$_d4"; then
				_dev_hit=1
			elif [ -n "$_src_ip" ] && is_valid_ipv6 "$_src_ip"; then
				if [ -n "$_d6" ] && _ipv6_in_cidr "$_src_ip" "$_d6"; then
					_dev_hit=1
				elif [ -n "$_dsuf" ] && _ipv6_matches_suffix "$_src_ip" "$_dsuf"; then
					_dev_hit=1
				fi
			fi

			if [ "$_dev_hit" = "1" ]; then
				_matched_stage="bypass_device"
				_matched_rule="$_dsec"
				if [ "$_d_act" = "gateway" ]; then
					_cfg_action="gateway"
					_cfg_gw="$_d_gw"
				else
					_cfg_action="direct"
				fi
				break
			fi
		done
	fi

	# Stage 4: Priority-ordered split-routing rules
	if [ -z "$_matched_stage" ]; then
		for _r in $(_nft_sorted_enabled_rules); do
			_r_act="$(uci_get_option opensplit "$_r" action gateway)"
			_r_gw="$(uci_get_option opensplit "$_r" gateway "")"
			if [ "$_r_act" = "gateway" ] && [ "$(gw_var "$_r_gw" ENABLED)" != "1" ]; then
				continue
			fi

			# Proto match
			_r_proto="$(uci_get_option opensplit "$_r" proto all)"
			case "$_r_proto" in
				all) ;;
				tcpudp)
					[ "$_proto" = "tcp" ] || [ "$_proto" = "udp" ] || continue
					;;
				*)
					[ "$_proto" = "$_r_proto" ] || continue
					;;
			esac

			# Port match
			_r_ports="$(uci_get_list opensplit "$_r" dst_port)"
			if [ -n "$_r_ports" ]; then
				[ "$_port" -gt 0 ] || continue
				_port_in_specs "$_port" "$_r_ports" || continue
			fi

			# Source match (OR across src_mac, src_ip, src_ip6; empty = match all)
			_r_smac="$(uci_get_list opensplit "$_r" src_mac)"
			_r_s4="$(uci_get_list opensplit "$_r" src_ip)"
			_r_s6="$(uci_get_list opensplit "$_r" src_ip6)"
			if [ -n "$_r_smac" ] || [ -n "$_r_s4" ] || [ -n "$_r_s6" ]; then
				_src_ok=0
				for _m in $_r_smac; do
					[ -n "$_src_mac" ] && [ "$_src_mac" = "$(normalize_mac "$_m")" ] && _src_ok=1
				done
				if [ "$_src_ok" = "0" ] && [ -n "$_src_ip" ] && is_valid_ipv4 "$_src_ip"; then
					for _c in $_r_s4; do
						_ipv4_in_cidr "$_src_ip" "$_c" && _src_ok=1 && break
					done
				fi
				if [ "$_src_ok" = "0" ] && [ -n "$_src_ip" ] && is_valid_ipv6 "$_src_ip"; then
					for _c in $_r_s6; do
						_ipv6_in_cidr "$_src_ip" "$_c" && _src_ok=1 && break
					done
				fi
				[ "$_src_ok" = "1" ] || continue
			fi

			# Destination match (OR across geoip, geosite, domain, dst_ip, dst_ip6; empty = match all)
			_r_gip="$(uci_get_list opensplit "$_r" geoip)"
			_r_gs="$(uci_get_list opensplit "$_r" geosite)"
			_r_dom="$(uci_get_list opensplit "$_r" domain)"
			_r_d4="$(uci_get_list opensplit "$_r" dst_ip)"
			_r_d6="$(uci_get_list opensplit "$_r" dst_ip6)"

			if [ -n "$_r_gip" ] || [ -n "$_r_gs" ] || [ -n "$_r_dom" ] || [ -n "$_r_d4" ] || [ -n "$_r_d6" ]; then
				_dst_ok=0
				# Inline dst_ip / dst_ip6
				if [ -n "$_resolved_ip" ] && [ "$_fam_short" = "v4" ]; then
					for _c in $_r_d4; do
						_ipv4_in_cidr "$_resolved_ip" "$_c" && _dst_ok=1 && break
					done
				elif [ -n "$_resolved_ip" ] && [ "$_fam_short" = "v6" ]; then
					for _c in $_r_d6; do
						_ipv6_in_cidr "$_resolved_ip" "$_c" && _dst_ok=1 && break
					done
				fi
				# GeoIP sets
				if [ "$_dst_ok" = "0" ] && [ -n "$_resolved_ip" ]; then
					for _t in $_r_gip; do
						_st="$(sanitize_tag "$_t")"
						if _ip_in_cidr_file "$_resolved_ip" "$_fam_short" "${OPENSPLIT_GEO_DIR}/geoip_${_st}.${_fam_short}"; then
							_dst_ok=1; break
						fi
					done
				fi
				# Inline domains & GeoSite (when target is a domain)
				if [ "$_dst_ok" = "0" ] && [ "$_is_domain" = "1" ]; then
					for _dom in $_r_dom; do
						_domain_matches_suffix "$_target" "$_dom" && _dst_ok=1 && break
					done
				fi
				if [ "$_dst_ok" = "0" ] && [ "$_is_domain" = "1" ]; then
					for _t in $_r_gs; do
						_st="$(sanitize_tag "$_t")"
						if _domain_in_file "$_target" "${OPENSPLIT_GEO_DIR}/geosite_${_st}.domains"; then
							_dst_ok=1; break
						fi
					done
				fi
				[ "$_dst_ok" = "1" ] || continue
			fi

			_matched_stage="rule"
			_matched_rule="$_r"
			_cfg_action="$_r_act"
			[ "$_r_act" = "gateway" ] && _cfg_gw="$_r_gw"
			break
		done
	fi

	# Stage 4b: Fake-IP fallback (RFC 2544 198.18.0.0/15 when default_policy is direct)
	if [ -z "$_matched_stage" ] && [ "$_fam_short" = "v4" ] && [ -n "$_resolved_ip" ]; then
		if [ "$OPENSPLIT_DEFAULT_POLICY" = "direct" ] || [ "$(gw_var "$OPENSPLIT_DEFAULT_POLICY" ENABLED)" != "1" ]; then
			if _ipv4_in_cidr "$_resolved_ip" "198.18.0.0/15"; then
				_fakeip_gw="$(route_find_primary_v4_gateway)"
				if [ -n "$_fakeip_gw" ]; then
					_matched_stage="rule"
					_matched_rule="fakeip_fallback"
					_cfg_action="gateway"
					_cfg_gw="$_fakeip_gw"
				fi
			fi
		fi
	fi

	# Stage 5: Default policy
	if [ -z "$_matched_stage" ]; then
		_matched_stage="default_policy"
		_matched_rule="default"
		if [ "$OPENSPLIT_DEFAULT_POLICY" != "direct" ] && [ "$(gw_var "$OPENSPLIT_DEFAULT_POLICY" ENABLED)" = "1" ]; then
			_cfg_action="gateway"
			_cfg_gw="$OPENSPLIT_DEFAULT_POLICY"
		else
			_cfg_action="direct"
			_cfg_gw=""
		fi
	fi

	# Resolve effective action considering failover state
	_eff_action="$_cfg_action"
	_eff_gw="$_cfg_gw"
	_failover_active=0
	_fwmark="$OPENSPLIT_DIRECT_MARK"
	_rt_table=254

	if [ "$_cfg_action" = "gateway" ] && [ -n "$_cfg_gw" ]; then
		_res_gw="$(route_resolve_effective_gateway "$_cfg_gw" "$_fam_short")"
		if [ "$_res_gw" = "direct" ]; then
			_eff_action="direct"
			_eff_gw=""
			_failover_active=1
			_fwmark="$OPENSPLIT_DIRECT_MARK"
			_rt_table=254
		else
			_eff_action="gateway"
			_eff_gw="$_res_gw"
			[ "$_res_gw" != "$_cfg_gw" ] && _failover_active=1
			_fwmark="$(gw_var "$_res_gw" FWMARK)"
			_rt_table="$(gw_var "$_res_gw" RT_TABLE)"
		fi
	fi

	# Kernel route lookup
	_kroute=""
	if [ -n "$_resolved_ip" ] && command -v ip >/dev/null 2>&1; then
		_ip_flag="-4"
		[ "$_fam_short" = "v6" ] && _ip_flag="-6"
		if [ "$_eff_action" = "gateway" ] && [ -n "$_fwmark" ]; then
			_kroute="$(ip "$_ip_flag" route get "$_resolved_ip" mark "$_fwmark" 2>/dev/null | head -n 1 | tr -d '\r' || true)"
		else
			_kroute="$(ip "$_ip_flag" route get "$_resolved_ip" 2>/dev/null | head -n 1 | tr -d '\r' || true)"
		fi
	fi
	if [ -z "$_kroute" ] && [ "$_eff_action" = "gateway" ] && [ -n "$_eff_gw" ]; then
		_nh="$(gw_var "$_eff_gw" IPV4)"
		[ "$_fam_short" = "v6" ] && _nh="$(gw_var "$_eff_gw" IPV6)"
		_kroute="${_resolved_ip:-$_target} via ${_nh} dev $(gw_var "$_eff_gw" IFACE_DEV) table ${_rt_table}"
	fi

	_dns_upstream=""
	if [ "$_is_domain" = "1" ] && command -v geo_resolve_domain_dns >/dev/null 2>&1; then
		_dns_upstream="$(geo_resolve_domain_dns "$_target")"
	fi

	if [ "$_json" = "1" ]; then
		printf '{"target":%s,"resolved_ip":%s,"family":%s,"src_ip":%s,"src_mac":%s,"proto":%s,"port":%s,"matched_stage":%s,"matched_rule":%s,"configured_action":%s,"configured_gateway":%s,"effective_action":%s,"effective_gateway":%s,"failover_active":%s,"fwmark":%s,"rt_table":%s,"kernel_route":%s,"dns_upstream":%s}\n' \
			"$(json_str "$_target")" \
			"$(json_str "$_resolved_ip")" \
			"$(json_str "$_family")" \
			"$(json_str "$_src_ip")" \
			"$(json_str "$_src_mac")" \
			"$(json_str "$_proto")" \
			"$_port" \
			"$(json_str "$_matched_stage")" \
			"$(json_str "$_matched_rule")" \
			"$(json_str "$_cfg_action")" \
			"$(json_str "$_cfg_gw")" \
			"$(json_str "$_eff_action")" \
			"$(json_str "$_eff_gw")" \
			"$(json_bool "$_failover_active")" \
			"$(json_str "$_fwmark")" \
			"${_rt_table:-254}" \
			"$(json_str "$_kroute")" \
			"$(json_str "$_dns_upstream")"
	else
		printf 'Target             : %s (%s, %s)\n' "$_target" "${_resolved_ip:-unresolved}" "$_family"
		printf 'Matched Stage      : %s (%s)\n' "$_matched_stage" "$_matched_rule"
		printf 'Configured Action  : %s%s\n' "$_cfg_action" "${_cfg_gw:+ -> $_cfg_gw}"
		printf 'Effective Action   : %s%s (failover=%s)\n' "$_eff_action" "${_eff_gw:+ -> $_eff_gw}" "$(json_bool "$_failover_active")"
		printf 'fwmark / rt_table  : %s / %s\n' "$_fwmark" "$_rt_table"
		printf 'Kernel Route       : %s\n' "${_kroute:-n/a}"
		if [ -n "$_dns_upstream" ]; then
			printf 'DNS Upstream       : %s\n' "$_dns_upstream"
		fi
	fi
	return 0
}

# ------------------------------------------------------------------------------
# Gateway IPv6 Auto-Lookup (`opensplit resolve-gw-v6 <ipv4> ...`)
# ------------------------------------------------------------------------------

core_resolve_gw_v6() {
	_ipv4=""
	_iface=""
	_mac=""
	_active=1
	_json=0

	while [ "$#" -gt 0 ]; do
		case "$1" in
			--iface)
				shift; _iface="${1:-}" ;;
			--mac)
				shift; _mac="${1:-}" ;;
			--no-probe)
				_active=0 ;;
			--json)
				_json=1 ;;
			-*)
				log_error "resolve-gw-v6: unknown option '$1'"
				return 1
				;;
			*)
				if [ -z "$_ipv4" ]; then
					_ipv4="$1"
				fi
				;;
		esac
		shift
	done

	if [ -z "$_ipv4" ] || ! is_valid_ipv4 "$_ipv4"; then
		if [ "$_json" = "1" ]; then
			printf '{"ok":false,"error":"Invalid or missing IPv4 address"}\n'
		else
			log_error "resolve-gw-v6: valid IPv4 address is required"
		fi
		return 1
	fi

	_dev=""
	if [ -n "$_iface" ]; then
		_dev="$(resolve_iface_dev "$_iface")"
		if ! is_valid_iface "$_dev"; then
			if [ "$_json" = "1" ]; then
				printf '{"ok":false,"error":"Invalid interface name"}\n'
			else
				log_error "resolve-gw-v6: invalid --iface '$_iface'"
			fi
			return 1
		fi
	fi

	if [ -n "$_mac" ]; then
		if ! is_valid_mac "$_mac"; then
			if [ "$_json" = "1" ]; then
				printf '{"ok":false,"error":"Invalid MAC address"}\n'
			else
				log_error "resolve-gw-v6: invalid --mac '$_mac'"
			fi
			return 1
		fi
		_mac="$(normalize_mac "$_mac")"
	fi

	_ok=0
	if route_resolve_gw_ipv6_from_ipv4 "$_ipv4" "$_dev" "$_mac" "$_active"; then
		_ok=1
	fi

	_cands_json=""
	if [ -n "$ROUTE_RES_CANDIDATES" ]; then
		_old_ifs="$IFS"
		IFS='
'
		for _c in $ROUTE_RES_CANDIDATES; do
			[ -n "$_c" ] || continue
			_cands_json="${_cands_json}${_cands_json:+,}$(json_str "$_c")"
		done
		IFS="$_old_ifs"
	fi

	if [ "$_json" = "1" ]; then
		if [ "$_ok" = "1" ]; then
			printf '{"ok":true,"ipv4":%s,"ipv6":%s,"scope":%s,"iface":%s,"mac":%s,"candidates":[%s]}\n' \
				"$(json_str "$_ipv4")" \
				"$(json_str "$ROUTE_RES_IPV6")" \
				"$(json_str "$ROUTE_RES_SCOPE")" \
				"$(json_str "$ROUTE_RES_DEV")" \
				"$(json_str "$ROUTE_RES_MAC")" \
				"$_cands_json"
		else
			_err_msg="No IPv6 neighbor found for IPv4 ${_ipv4}"
			if [ -z "$ROUTE_RES_MAC" ]; then
				_err_msg="Could not resolve MAC address for IPv4 ${_ipv4} from ARP/neighbor table"
			fi
			printf '{"ok":false,"ipv4":%s,"ipv6":"","scope":"","iface":%s,"mac":%s,"candidates":[],"error":%s}\n' \
				"$(json_str "$_ipv4")" \
				"$(json_str "$ROUTE_RES_DEV")" \
				"$(json_str "$ROUTE_RES_MAC")" \
				"$(json_str "$_err_msg")"
		fi
	else
		if [ "$_ok" = "1" ]; then
			printf 'IPv4       : %s\n' "$_ipv4"
			printf 'IPv6       : %s (%s)\n' "$ROUTE_RES_IPV6" "${ROUTE_RES_SCOPE:-unknown}"
			printf 'Interface  : %s\n' "${ROUTE_RES_DEV:-n/a}"
			printf 'MAC        : %s\n' "${ROUTE_RES_MAC:-n/a}"
		else
			log_warn "Could not resolve IPv6 address for gateway IPv4 '$_ipv4'"
			return 1
		fi
	fi
	return 0
}
