#!/bin/sh
# OpenSplit GeoIP / GeoSite data pipeline & dnsmasq-full nftset generator
# Pure POSIX sh / BusyBox ash compatible (zero bashisms).
#
# Responsibilities (docs/ARCHITECTURE.md §6):
# - Resolve upstream mirrors (jsdelivr, github, ghproxy, custom), file:/path, url:https://...
# - Download with curl / uclient-fetch / wget, timeouts, retries, lockfile & atomic swap
# - Parse and normalize IPv4/IPv6 CIDRs (<geo_dir>/geoip_<safe>.v4|.v6) and domains (.domains)
# - Maintain <geo_dir>/meta.json matching §9 state.json "geo" schema
# - Generate <dnsmasq_conf_dir>/90-opensplit-geosite.conf with batched nftset directives
# - Export clean helpers for core.sh, nft.sh, watchdog.sh, CLI, and rpcd

# Guard against duplicate sourcing unless directly executed
if [ "${_OPENSPLIT_GEO_LOADED:-0}" = "1" ]; then
	case "$0" in
		*/geo.sh|geo.sh) ;;
		*) return 0 2>/dev/null || exit 0 ;;
	esac
fi
_OPENSPLIT_GEO_LOADED=1

OPENSPLIT_LIB_DIR="${OPENSPLIT_LIB_DIR:-/usr/lib/opensplit}"

# Source common helpers (env overrides, logging, UCI, locking, sanitize_tag, JSON)
if [ -f "${OPENSPLIT_LIB_DIR}/common.sh" ]; then
	. "${OPENSPLIT_LIB_DIR}/common.sh"
else
	# Minimal standalone fallback if geo.sh is sourced without common.sh
	OPENSPLIT_STATE_DIR="${OPENSPLIT_STATE_DIR:-/var/run/opensplit}"
	OPENSPLIT_GEO_DIR="${OPENSPLIT_GEO_DIR:-/var/lib/opensplit/geo}"
	OPENSPLIT_SYS_ROOT="${OPENSPLIT_SYS_ROOT:-/}"
	OPENSPLIT_UCI_CONF_DIR="${OPENSPLIT_UCI_CONF_DIR:-/etc/config}"
	OPENSPLIT_DNSMASQ_DIR="${OPENSPLIT_DNSMASQ_DIR:-}"
	OPENSPLIT_BIN_PATH="${OPENSPLIT_BIN_PATH:-}"
	OPENSPLIT_DRY_RUN="${OPENSPLIT_DRY_RUN:-0}"
	case "$OPENSPLIT_SYS_ROOT" in
		/) SYS_ROOT="" ;;
		*/) SYS_ROOT="${OPENSPLIT_SYS_ROOT%/}" ;;
		*) SYS_ROOT="$OPENSPLIT_SYS_ROOT" ;;
	esac
	if [ -n "$OPENSPLIT_BIN_PATH" ]; then
		case ":$PATH:" in
			*":$OPENSPLIT_BIN_PATH:"*) ;;
			*) PATH="${OPENSPLIT_BIN_PATH}:${PATH}"; export PATH ;;
		esac
	fi
	log_error() { printf '[opensplit][error] %s\n' "$*" >&2; }
	log_warn()  { printf '[opensplit][warn] %s\n' "$*" >&2; }
	log_info()  { printf '[opensplit][info] %s\n' "$*" >&2; }
	log_debug() { [ "${OPENSPLIT_LOG_LEVEL:-info}" = "debug" ] && printf '[opensplit][debug] %s\n' "$*" >&2 || true; }
	ensure_dir() { [ -n "$1" ] && [ ! -d "$1" ] && mkdir -p "$1"; }
	now_epoch() { date +%s; }
	os_uci() { uci -c "$OPENSPLIT_UCI_CONF_DIR" "$@"; }
	uci_get_option() {
		_v="$(os_uci -q get "${1}.${2}.${3}" 2>/dev/null || true)"
		if [ -n "$_v" ]; then printf '%s\n' "$_v"; else printf '%s\n' "${4:-}"; fi
	}
	uci_get_bool() {
		_v="$(uci_get_option "$1" "$2" "$3" "${4:-0}")"
		case "$_v" in 1|true|TRUE|yes|YES|on|ON) echo 1 ;; *) echo 0 ;; esac
	}
	uci_get_list() {
		_l="$(os_uci -q show "${1}.${2}.${3}" 2>/dev/null || true)"
		[ -z "$_l" ] && return 0
		printf '%s\n' "${_l#*=}" | awk '{
			s = $0
			if (index(s, "\x27") > 0) {
				while (match(s, /\x27[^\x27]*\x27/)) {
					t = substr(s, RSTART + 1, RLENGTH - 2)
					if (t != "") print t
					s = substr(s, RSTART + RLENGTH)
				}
			} else {
				n = split(s, p, /[ \t]+/)
				for (i = 1; i <= n; i++) if (p[i] != "") print p[i]
			}
		}'
	}
	uci_list_sections() {
		os_uci -q show "$1" 2>/dev/null | awk -v pkg="$1" -v st="$2" '{
			pref = pkg "."
			if (index($0, pref) != 1) next
			r = substr($0, length(pref) + 1)
			eq = index(r, "=")
			if (eq <= 1) next
			if (index(substr(r, 1, eq - 1), ".") == 0 && substr(r, eq + 1) == st) print substr(r, 1, eq - 1)
		}'
	}
	atomic_write_stdin() {
		ensure_dir "$(dirname "$1")"
		_t="${1}.tmp.$$"
		if cat > "$_t"; then mv -f "$_t" "$1"; else rm -f "$_t" 2>/dev/null || true; return 1; fi
	}
	json_escape() {
		printf '%s' "$1" | awk 'BEGIN{ORS=""}{if(NR>1)printf "\\n";s=$0;gsub(/\\/,"\\\\",s);gsub(/"/,"\\\"",s);gsub(/\t/,"\\t",s);gsub(/\r/,"\\r",s);printf "%s",s}'
	}
	json_str() { printf '"%s"' "$(json_escape "$1")"; }
	json_bool() { case "$1" in 1|true|TRUE|yes) printf 'true' ;; *) printf 'false' ;; esac; }
	opensplit_lock() {
		ensure_dir "$OPENSPLIT_STATE_DIR"
		_ld="${OPENSPLIT_STATE_DIR}/${1}.lock"
		_w=0
		while ! mkdir "$_ld" 2>/dev/null; do
			if [ "$_w" -ge "${2:-15}" ]; then return 1; fi
			sleep 1
			_w=$((_w + 1))
		done
		printf '%s\n' "$$" > "${_ld}/pid" 2>/dev/null || true
	}
	opensplit_unlock() { rm -rf "${OPENSPLIT_STATE_DIR}/${1}.lock" 2>/dev/null || true; }
	sanitize_tag() {
		case "$1" in
			file:*|url:*)
				if command -v sha256sum >/dev/null 2>&1; then
					printf 'custom_%s\n' "$(printf '%s' "$1" | sha256sum | awk '{print substr($1,1,8)}')"
				elif command -v md5sum >/dev/null 2>&1; then
					printf 'custom_%s\n' "$(printf '%s' "$1" | md5sum | awk '{print substr($1,1,8)}')"
				else
					printf 'custom_%s\n' "$(printf '%s' "$1" | cksum | awk '{printf "%08x\n",$1}' | cut -c1-8)"
				fi
				;;
			*)
				printf '%s\n' "$1" | tr 'A-Z' 'a-z' | sed -e 's/!/not_/g' -e 's/[^a-z0-9_]/_/g' -e 's/__*/_/g' -e 's/^_//' -e 's/_$//'
				;;
		esac
	}
fi

# Download tunables (overridable in tests)
OPENSPLIT_GEO_TIMEOUT="${OPENSPLIT_GEO_TIMEOUT:-30}"
OPENSPLIT_GEO_RETRIES="${OPENSPLIT_GEO_RETRIES:-3}"
OPENSPLIT_GEO_RETRY_DELAY="${OPENSPLIT_GEO_RETRY_DELAY:-1}"

# ------------------------------------------------------------------------------
# Tag Sanitization & Set Naming
# ------------------------------------------------------------------------------

geo_sanitize_tag() {
	sanitize_tag "$1"
}

# Print canonical nftables set prefix: geoip_<safe_tag> or geosite_<safe_tag>
geo_set_name() {
	_type="$1"
	_raw="$2"
	_safe="$(geo_sanitize_tag "$_raw")"
	printf '%s_%s\n' "$_type" "$_safe"
}

# Print normalized cache file paths for a given tag
geo_file_v4() {
	printf '%s/geoip_%s.v4\n' "$OPENSPLIT_GEO_DIR" "$(geo_sanitize_tag "$1")"
}

geo_file_v6() {
	printf '%s/geoip_%s.v6\n' "$OPENSPLIT_GEO_DIR" "$(geo_sanitize_tag "$1")"
}

geo_file_domains() {
	printf '%s/geosite_%s.domains\n' "$OPENSPLIT_GEO_DIR" "$(geo_sanitize_tag "$1")"
}

# ------------------------------------------------------------------------------
# Mirror & Source URL Resolution (docs/ARCHITECTURE.md §6.1)
# ------------------------------------------------------------------------------

geo_get_mirror() {
	uci_get_option opensplit main geo_mirror "jsdelivr"
}

geo_mirror_base_url() {
	_mirror="${1:-$(geo_get_mirror)}"
	case "$_mirror" in
		github)
			printf '%s\n' "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo"
			;;
		jsdelivr)
			printf '%s\n' "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo"
			;;
		ghproxy)
			printf '%s\n' "https://gh-proxy.com/https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo"
			;;
		custom)
			_custom="$(uci_get_option opensplit main geo_custom_base_url "")"
			printf '%s\n' "${_custom%/}"
			;;
		*)
			log_warn "Unknown geo_mirror '${_mirror}', falling back to jsdelivr"
			printf '%s\n' "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo"
			;;
	esac
}

# Resolve download URL for (type, raw_tag, is_fallback)
# Returns empty string for file: sources (handled directly from filesystem).
geo_resolve_url() {
	_type="$1"
	_raw="$2"
	_fallback="${3:-0}"

	case "$_raw" in
		file:*)
			return 0
			;;
		url:*)
			if [ "$_fallback" = "1" ]; then
				return 0
			fi
			printf '%s\n' "${_raw#url:}"
			return 0
			;;
	esac

	if [ "$_fallback" = "1" ]; then
		if [ "$_type" = "geoip" ]; then
			printf 'https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/%s.txt\n' "$_raw"
		fi
		return 0
	fi

	_base="$(geo_mirror_base_url)"
	if [ -z "$_base" ]; then
		log_error "geo_custom_base_url is empty while geo_mirror='custom'"
		return 1
	fi

	case "$_type" in
		geoip)
			printf '%s/geoip/%s.list\n' "$_base" "$_raw"
			;;
		geosite)
			printf '%s/geosite/%s.list\n' "$_base" "$_raw"
			;;
		*)
			return 1
			;;
	esac
}

# Resolve local filesystem path for file:/path reference (SYS_ROOT aware)
_geo_resolve_local_file() {
	_path="${1#file:}"
	if [ -f "$_path" ]; then
		printf '%s\n' "$_path"
		return 0
	fi
	if [ -n "$SYS_ROOT" ] && [ -f "${SYS_ROOT}${_path}" ]; then
		printf '%s\n' "${SYS_ROOT}${_path}"
		return 0
	fi
	printf '%s\n' "$_path"
	return 1
}

# ------------------------------------------------------------------------------
# HTTP Fetcher with Retries & Timeouts (curl / uclient-fetch / wget)
# ------------------------------------------------------------------------------

geo_fetch_url() {
	_url="$1"
	_dest="$2"
	_timeout="${OPENSPLIT_GEO_TIMEOUT:-30}"
	_retries="${OPENSPLIT_GEO_RETRIES:-3}"
	_delay="${OPENSPLIT_GEO_RETRY_DELAY:-1}"
	_connect_timeout="$_timeout"
	if [ "$_connect_timeout" -gt 10 ]; then
		_connect_timeout=10
	fi

	_tool=""
	if command -v curl >/dev/null 2>&1; then
		_tool="curl"
	elif command -v uclient-fetch >/dev/null 2>&1; then
		_tool="uclient-fetch"
	elif command -v wget >/dev/null 2>&1; then
		_tool="wget"
	else
		log_error "No HTTP client found (need curl, uclient-fetch, or wget)"
		return 1
	fi

	_attempt=1
	while [ "$_attempt" -le "$_retries" ]; do
		rm -f "$_dest" 2>/dev/null || true
		_rc=1
		case "$_tool" in
			curl)
				curl -fsSL --connect-timeout "$_connect_timeout" --max-time "$_timeout" -o "$_dest" "$_url" 2>/dev/null
				_rc=$?
				;;
			uclient-fetch)
				uclient-fetch -T "$_timeout" -q -O "$_dest" "$_url" 2>/dev/null
				_rc=$?
				;;
			wget)
				wget -T "$_timeout" -q -O "$_dest" "$_url" 2>/dev/null
				_rc=$?
				;;
		esac

		if [ "$_rc" -eq 0 ] && [ -s "$_dest" ]; then
			return 0
		fi

		log_debug "Fetch attempt ${_attempt}/${_retries} failed (${_tool}, rc=${_rc}) for ${_url}"
		if [ "$_attempt" -lt "$_retries" ] && [ "$_delay" -gt 0 ]; then
			sleep "$_delay"
		fi
		_attempt=$((_attempt + 1))
	done

	rm -f "$_dest" 2>/dev/null || true
	return 1
}

# ------------------------------------------------------------------------------
# GeoIP & GeoSite Parsers / Normalizers (docs/ARCHITECTURE.md §6.2)
# ------------------------------------------------------------------------------

# Normalize raw GeoIP list into atomic <out_v4> and <out_v6> CIDR files.
# Strips comments (#, //), CR, whitespace, Clash prefixes (IP-CIDR, IP-CIDR6)
# and trailing options (,no-resolve), validates IPv4/IPv6 & prefix lengths, deduplicates.
geo_normalize_geoip() {
	_raw_file="$1"
	_out_v4="$2"
	_out_v6="$3"

	ensure_dir "$(dirname "$_out_v4")"
	ensure_dir "$(dirname "$_out_v6")"

	_tmp_v4="${_out_v4}.tmp.$$"
	_tmp_v6="${_out_v6}.tmp.$$"
	: > "$_tmp_v4"
	: > "$_tmp_v6"

	_stats="$(awk -v v4f="$_tmp_v4" -v v6f="$_tmp_v6" '
	function is_valid_v4(ip,    n, o, i) {
		n = split(ip, o, ".")
		if (n != 4) return 0
		for (i = 1; i <= 4; i++) {
			if (o[i] !~ /^[0-9]+$/) return 0
			if (length(o[i]) > 1 && substr(o[i], 1, 1) == "0") return 0
			if (o[i] + 0 < 0 || o[i] + 0 > 255) return 0
		}
		return 1
	}
	function is_valid_v6(ip,    c, ndc, n, g, i, pos, left, right, nl, nr, gl, gr) {
		if (ip == "" || ip ~ /[^0-9a-fA-F:]/) return 0
		if (ip ~ /:::/) return 0
		c = ip
		ndc = gsub(/::/, "::", c)
		if (ndc > 1) return 0
		if (ndc == 0) {
			n = split(ip, g, ":")
			if (n != 8) return 0
			for (i = 1; i <= n; i++) {
				if (length(g[i]) < 1 || length(g[i]) > 4 || g[i] !~ /^[0-9a-fA-F]+$/) return 0
			}
			return 1
		}
		pos = index(ip, "::")
		left = substr(ip, 1, pos - 1)
		right = substr(ip, pos + 2)
		nl = 0; nr = 0
		if (left != "") {
			nl = split(left, gl, ":")
			for (i = 1; i <= nl; i++) {
				if (length(gl[i]) < 1 || length(gl[i]) > 4 || gl[i] !~ /^[0-9a-fA-F]+$/) return 0
			}
		}
		if (right != "") {
			nr = split(right, gr, ":")
			for (i = 1; i <= nr; i++) {
				if (length(gr[i]) < 1 || length(gr[i]) > 4 || gr[i] !~ /^[0-9a-fA-F]+$/) return 0
			}
		}
		if (nl + nr >= 8) return 0
		return 1
	}
	BEGIN { v4c = 0; v6c = 0; bad = 0 }
	{
		line = $0
		sub(/\r$/, "", line)
		sub(/#.*/, "", line)
		sub(/\/\/.*/, "", line)
		gsub(/^[ \t]+|[ \t]+$/, "", line)
		if (line == "") next

		# Strip optional Clash rule prefixes (IP-CIDR, IP-CIDR6, SRC-IP-CIDR, ...)
		low = tolower(line)
		if (low ~ /^(src-)?ip-cidr6?,/) {
			sub(/^[^,]+,/, "", line)
		}
		# Strip trailing Clash modifiers (e.g. ,no-resolve or ,DIRECT)
		sub(/,.*$/, "", line)
		gsub(/^[ \t]+|[ \t]+$/, "", line)
		if (line == "") next

		# Separate address and optional /prefix
		slash = index(line, "/")
		if (slash > 0) {
			addr = substr(line, 1, slash - 1)
			mask = substr(line, slash + 1)
			if (mask !~ /^[0-9]+$/) { bad++; next }
			mval = mask + 0
		} else {
			addr = line
			mask = ""
			mval = -1
		}

		if (index(addr, ":") > 0) {
			# IPv6 candidate
			if (!is_valid_v6(addr)) { bad++; next }
			if (mask != "" && (mval < 0 || mval > 128)) { bad++; next }
			norm = tolower(addr)
			if (mask != "") norm = norm "/" mval
			if (!(norm in seen6)) {
				seen6[norm] = 1
				print norm > v6f
				v6c++
			}
		} else if (index(addr, ".") > 0) {
			# IPv4 candidate
			if (!is_valid_v4(addr)) { bad++; next }
			if (mask != "" && (mval < 0 || mval > 32)) { bad++; next }
			norm = addr
			if (mask != "") norm = norm "/" mval
			if (!(norm in seen4)) {
				seen4[norm] = 1
				print norm > v4f
				v4c++
			}
		} else {
			bad++
		}
	}
	END {
		close(v4f)
		close(v6f)
		printf "%d %d %d\n", v4c, v6c, bad
	}
	' "$_raw_file")"

	_rc=$?
	if [ "$_rc" -ne 0 ]; then
		rm -f "$_tmp_v4" "$_tmp_v6" 2>/dev/null || true
		return 1
	fi

	set -- $_stats
	_v4_cnt="${1:-0}"
	_v6_cnt="${2:-0}"
	_bad_cnt="${3:-0}"

	if [ "$_bad_cnt" -gt 0 ]; then
		log_debug "GeoIP normalizer skipped ${_bad_cnt} invalid line(s) from ${_raw_file}"
	fi

	mv -f "$_tmp_v4" "$_out_v4"
	mv -f "$_tmp_v6" "$_out_v6"
	printf '%s %s\n' "$_v4_cnt" "$_v6_cnt"
	return 0
}

# Normalize domain stream from stdin, outputting deduplicated valid lowercase domains.
# Logs skipped regexp:/keyword: entries via stderr marker only if requested.
_geo_normalize_geosite_awk() {
	awk -v skip_file="${1:-}" '
	function is_valid_dom(d,    n, lbl, i, L) {
		if (length(d) < 1 || length(d) > 253) return 0
		if (d ~ /\.\./) return 0
		if (d !~ /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/) return 0
		# Reject pure numeric IPv4 strings in domain lists
		if (d ~ /^[0-9.]+$/) return 0
		n = split(d, lbl, ".")
		for (i = 1; i <= n; i++) {
			L = length(lbl[i])
			if (L < 1 || L > 63) return 0
			if (substr(lbl[i], 1, 1) == "-" || substr(lbl[i], L, 1) == "-") return 0
		}
		return 1
	}
	BEGIN { ok = 0; skipped_unsupported = 0; bad = 0 }
	{
		line = $0
		sub(/\r$/, "", line)
		sub(/#.*/, "", line)
		sub(/\/\/.*/, "", line)
		gsub(/^[ \t]+|[ \t]+$/, "", line)
		if (line == "") next

		low = tolower(line)

		# Skip unsupported pattern types safely
		if (low ~ /^(regexp|keyword|include):/ || low ~ /^domain-(keyword|regex),/) {
			skipped_unsupported++
			next
		}

		# Strip supported Clash / v2fly / MetaCubeX prefixes
		if (low ~ /^domain-suffix,/) {
			sub(/^[^,]+,/, "", line)
			sub(/,.*$/, "", line)
		} else if (low ~ /^domain,/) {
			sub(/^[^,]+,/, "", line)
			sub(/,.*$/, "", line)
		} else if (low ~ /^full:/) {
			sub(/^[^:]+:/, "", line)
		} else if (low ~ /^domain:/) {
			sub(/^[^:]+:/, "", line)
		}

		gsub(/^[ \t]+|[ \t]+$/, "", line)
		# Strip leading +., *., or . wildcard/subdomain markers
		if (substr(line, 1, 2) == "+." || substr(line, 1, 2) == "*.") {
			line = substr(line, 3)
		}
		while (substr(line, 1, 1) == ".") {
			line = substr(line, 2)
		}
		# Strip trailing FQDN dot
		while (length(line) > 0 && substr(line, length(line), 1) == ".") {
			line = substr(line, 1, length(line) - 1)
		}

		# Strip optional @attribute tags from v2fly lists (e.g. google.com @cn)
		sub(/[ \t]+@.*$/, "", line)
		gsub(/^[ \t]+|[ \t]+$/, "", line)

		dom = tolower(line)
		if (dom == "") next

		if (!is_valid_dom(dom)) {
			bad++
			next
		}
		if (!(dom in seen)) {
			seen[dom] = 1
			print dom
			ok++
		}
	}
	END {
		if (skip_file != "") {
			printf "%d %d %d\n", ok, skipped_unsupported, bad > skip_file
			close(skip_file)
		}
	}
	'
}

# Normalize raw GeoSite list into atomic <out_domains>.
geo_normalize_geosite() {
	_raw_file="$1"
	_out_dom="$2"

	ensure_dir "$(dirname "$_out_dom")"
	_tmp_dom="${_out_dom}.tmp.$$"
	_stat_file="${_out_dom}.stats.$$"

	if ! _geo_normalize_geosite_awk "$_stat_file" < "$_raw_file" > "$_tmp_dom"; then
		rm -f "$_tmp_dom" "$_stat_file" 2>/dev/null || true
		return 1
	fi

	_ok_cnt=0
	_unsup_cnt=0
	_bad_cnt=0
	if [ -f "$_stat_file" ]; then
		read -r _ok_cnt _unsup_cnt _bad_cnt < "$_stat_file" 2>/dev/null || true
		rm -f "$_stat_file" 2>/dev/null || true
	fi

	if [ "$_unsup_cnt" -gt 0 ]; then
		log_debug "GeoSite normalizer skipped ${_unsup_cnt} unsupported regexp/keyword line(s) from ${_raw_file}"
	fi
	if [ "$_bad_cnt" -gt 0 ]; then
		log_debug "GeoSite normalizer skipped ${_bad_cnt} invalid domain line(s) from ${_raw_file}"
	fi

	mv -f "$_tmp_dom" "$_out_dom"
	printf '%s\n' "$_ok_cnt"
	return 0
}

# ------------------------------------------------------------------------------
# Tag Collection from UCI Rules
# ------------------------------------------------------------------------------

# Collect deduplicated GeoIP / GeoSite tags from enabled UCI `rule` sections.
# Usage: geo_collect_tags [geoip|geosite|all]
# - filter=geoip   -> prints `<raw_tag>` per line
# - filter=geosite -> prints `<raw_tag>` per line
# - filter=all     -> prints `geoip <raw_tag>` and `geosite <raw_tag>` per line
geo_collect_tags() {
	_filter="${1:-all}"
	_rules="$(uci_list_sections opensplit rule)"
	if [ -z "$_rules" ]; then
		return 0
	fi

	(
		for _rule in $_rules; do
			_en="$(uci_get_bool opensplit "$_rule" enabled 1)"
			if [ "$_en" != "1" ]; then
				continue
			fi
			if [ "$_filter" = "all" ] || [ "$_filter" = "geoip" ]; then
				uci_get_list opensplit "$_rule" geoip | while IFS= read -r _tag; do
					[ -n "$_tag" ] || continue
					if [ "$_filter" = "all" ]; then
						printf 'geoip %s\n' "$_tag"
					else
						printf '%s\n' "$_tag"
					fi
				done
			fi
			if [ "$_filter" = "all" ] || [ "$_filter" = "geosite" ]; then
				uci_get_list opensplit "$_rule" geosite | while IFS= read -r _tag; do
					[ -n "$_tag" ] || continue
					if [ "$_filter" = "all" ]; then
						printf 'geosite %s\n' "$_tag"
					else
						printf '%s\n' "$_tag"
					fi
				done
			fi
		done
	) | awk '!seen[$0]++'
}

# ------------------------------------------------------------------------------
# Single-Tag & Full Update Pipeline
# ------------------------------------------------------------------------------

geo_update_tag() {
	_type="$1"
	_raw_tag="$2"
	_force="${3:-0}"

	ensure_dir "$OPENSPLIT_GEO_DIR"
	_safe="$(geo_sanitize_tag "$_raw_tag")"
	_raw_tmp="${OPENSPLIT_GEO_DIR}/.dl_${_type}_${_safe}.$$"

	# Determine source: local file vs remote download
	case "$_raw_tag" in
		file:*)
			_local_path="$(_geo_resolve_local_file "$_raw_tag")"
			if [ ! -f "$_local_path" ]; then
				log_warn "Local ${_type} file not found: ${_local_path}"
				return 1
			fi
			if [ "$_type" = "geoip" ]; then
				_out4="${OPENSPLIT_GEO_DIR}/geoip_${_safe}.v4"
				_out6="${OPENSPLIT_GEO_DIR}/geoip_${_safe}.v6"
				_counts="$(geo_normalize_geoip "$_local_path" "$_out4" "$_out6")" || return 1
				log_info "Loaded local GeoIP '${_raw_tag}' (${_safe}): v4/v6=${_counts}"
			else
				_outd="${OPENSPLIT_GEO_DIR}/geosite_${_safe}.domains"
				_cnt="$(geo_normalize_geosite "$_local_path" "$_outd")" || return 1
				log_info "Loaded local GeoSite '${_raw_tag}' (${_safe}): domains=${_cnt}"
			fi
			return 0
			;;
	esac

	# Skip download if cache already exists, non-empty, and force != 1?
	# When user runs update-geo, force defaults to 1 (always refresh upstream);
	# when called with force=0 (e.g. ensure), skip if cache already populated.
	if [ "$_force" != "1" ]; then
		if [ "$_type" = "geoip" ]; then
			if [ -s "${OPENSPLIT_GEO_DIR}/geoip_${_safe}.v4" ] || [ -s "${OPENSPLIT_GEO_DIR}/geoip_${_safe}.v6" ]; then
				log_debug "GeoIP '${_raw_tag}' cache exists, skipping download (force=0)"
				return 0
			fi
		elif [ -s "${OPENSPLIT_GEO_DIR}/geosite_${_safe}.domains" ]; then
			log_debug "GeoSite '${_raw_tag}' cache exists, skipping download (force=0)"
			return 0
		fi
	fi

	_url="$(geo_resolve_url "$_type" "$_raw_tag" 0)"
	if [ -z "$_url" ]; then
		log_error "Failed to resolve URL for ${_type}:${_raw_tag}"
		return 1
	fi

	log_info "Downloading ${_type} '${_raw_tag}' from ${_url}"
	_fetched=0
	if geo_fetch_url "$_url" "$_raw_tmp"; then
		_fetched=1
	else
		_fb_url="$(geo_resolve_url "$_type" "$_raw_tag" 1)"
		if [ -n "$_fb_url" ]; then
			log_warn "Primary download failed for ${_type} '${_raw_tag}', trying fallback ${_fb_url}"
			if geo_fetch_url "$_fb_url" "$_raw_tmp"; then
				_fetched=1
			fi
		fi
	fi

	if [ "$_fetched" != "1" ]; then
		rm -f "$_raw_tmp" 2>/dev/null || true
		log_error "Failed to download ${_type} '${_raw_tag}'; preserving existing cache"
		return 1
	fi

	# Parse into staging files first; reject empty/corrupt (e.g. HTML error page) before swapping cache
	if [ "$_type" = "geoip" ]; then
		_stage4="${OPENSPLIT_GEO_DIR}/.stage_geoip_${_safe}.v4.$$"
		_stage6="${OPENSPLIT_GEO_DIR}/.stage_geoip_${_safe}.v6.$$"
		_counts="$(geo_normalize_geoip "$_raw_tmp" "$_stage4" "$_stage6")"
		_rc=$?
		rm -f "$_raw_tmp" 2>/dev/null || true
		if [ "$_rc" -ne 0 ]; then
			rm -f "$_stage4" "$_stage6" 2>/dev/null || true
			return 1
		fi
		set -- $_counts
		_c4="${1:-0}"
		_c6="${2:-0}"
		if [ "$_c4" -eq 0 ] && [ "$_c6" -eq 0 ]; then
			rm -f "$_stage4" "$_stage6" 2>/dev/null || true
			log_error "Downloaded GeoIP '${_raw_tag}' contained 0 valid CIDRs; preserving existing cache"
			return 1
		fi
		mv -f "$_stage4" "${OPENSPLIT_GEO_DIR}/geoip_${_safe}.v4"
		mv -f "$_stage6" "${OPENSPLIT_GEO_DIR}/geoip_${_safe}.v6"
		log_info "Updated GeoIP '${_raw_tag}' (${_safe}): v4=${_c4}, v6=${_c6}"
	else
		_staged="${OPENSPLIT_GEO_DIR}/.stage_geosite_${_safe}.domains.$$"
		_cnt="$(geo_normalize_geosite "$_raw_tmp" "$_staged")"
		_rc=$?
		rm -f "$_raw_tmp" 2>/dev/null || true
		if [ "$_rc" -ne 0 ]; then
			rm -f "$_staged" 2>/dev/null || true
			return 1
		fi
		if [ "${_cnt:-0}" -eq 0 ]; then
			rm -f "$_staged" 2>/dev/null || true
			log_error "Downloaded GeoSite '${_raw_tag}' contained 0 valid domains; preserving existing cache"
			return 1
		fi
		mv -f "$_staged" "${OPENSPLIT_GEO_DIR}/geosite_${_safe}.domains"
		log_info "Updated GeoSite '${_raw_tag}' (${_safe}): domains=${_cnt}"
	fi

	return 0
}

# Ensure every referenced GeoIP/GeoSite file exists on disk before nftables build.
# Local file:/path sources are re-normalized immediately; remote tags get empty
# placeholder files if not yet downloaded so nft.sh never aborts on fresh install.
geo_ensure_files() {
	ensure_dir "$OPENSPLIT_GEO_DIR"
	_tags="$(geo_collect_tags all)"
	if [ -z "$_tags" ]; then
		return 0
	fi

	printf '%s\n' "$_tags" | while IFS=' ' read -r _type _raw_tag; do
		[ -n "$_type" ] && [ -n "$_raw_tag" ] || continue
		_safe="$(geo_sanitize_tag "$_raw_tag")"
		case "$_raw_tag" in
			file:*)
				geo_update_tag "$_type" "$_raw_tag" 1 || true
				;;
		esac
		if [ "$_type" = "geoip" ]; then
			[ -f "${OPENSPLIT_GEO_DIR}/geoip_${_safe}.v4" ] || : > "${OPENSPLIT_GEO_DIR}/geoip_${_safe}.v4"
			[ -f "${OPENSPLIT_GEO_DIR}/geoip_${_safe}.v6" ] || : > "${OPENSPLIT_GEO_DIR}/geoip_${_safe}.v6"
		else
			[ -f "${OPENSPLIT_GEO_DIR}/geosite_${_safe}.domains" ] || : > "${OPENSPLIT_GEO_DIR}/geosite_${_safe}.domains"
		fi
	done
	return 0
}

# ------------------------------------------------------------------------------
# Metadata JSON ($OPENSPLIT_GEO_DIR/meta.json & geo_get_meta_json)
# ------------------------------------------------------------------------------

_geo_count_lines() {
	if [ -f "$1" ]; then
		awk 'NF > 0 { c++ } END { printf "%d\n", c + 0 }' "$1"
	else
		echo 0
	fi
}

geo_check_dnsmasq_nftset() {
	if ! command -v dnsmasq >/dev/null 2>&1; then
		return 1
	fi
	if dnsmasq --version 2>/dev/null | grep -qi 'nftset'; then
		return 0
	fi
	return 1
}

_geo_build_meta_json() {
	_ts="${1:-0}"
	_mirror="$(geo_get_mirror)"
	_nftset_ok=0
	if geo_check_dnsmasq_nftset; then
		_nftset_ok=1
	fi

	# Collect all cached sets from OPENSPLIT_GEO_DIR (plus any referenced in UCI)
	_set_keys=""
	if [ -d "$OPENSPLIT_GEO_DIR" ]; then
		_set_keys="$(
			for _f in "${OPENSPLIT_GEO_DIR}"/geoip_*.v4 "${OPENSPLIT_GEO_DIR}"/geoip_*.v6 "${OPENSPLIT_GEO_DIR}"/geosite_*.domains; do
				[ -f "$_f" ] || continue
				_b="$(basename "$_f")"
				case "$_b" in
					geoip_*.v4)      printf '%s\n' "${_b%.v4}" ;;
					geoip_*.v6)      printf '%s\n' "${_b%.v6}" ;;
					geosite_*.domains) printf '%s\n' "${_b%.domains}" ;;
				esac
			done | awk '!seen[$0]++'
		)"
	fi

	printf '{\n'
	printf '  "last_updated": %s,\n' "$_ts"
	printf '  "mirror": %s,\n' "$(json_str "$_mirror")"
	printf '  "dnsmasq_nftset_supported": %s,\n' "$(json_bool "$_nftset_ok")"
	printf '  "sets": {'

	_first=1
	if [ -n "$_set_keys" ]; then
		printf '\n'
		for _key in $_set_keys; do
			if [ "$_first" = "0" ]; then
				printf ',\n'
			fi
			_first=0
			case "$_key" in
				geoip_*)
					_c4="$(_geo_count_lines "${OPENSPLIT_GEO_DIR}/${_key}.v4")"
					_c6="$(_geo_count_lines "${OPENSPLIT_GEO_DIR}/${_key}.v6")"
					printf '    %s: { "v4_count": %s, "v6_count": %s }' "$(json_str "$_key")" "$_c4" "$_c6"
					;;
				geosite_*)
					_cd="$(_geo_count_lines "${OPENSPLIT_GEO_DIR}/${_key}.domains")"
					printf '    %s: { "domain_count": %s }' "$(json_str "$_key")" "$_cd"
					;;
			esac
		done
		printf '\n  '
	fi
	printf '}\n'
	printf '}\n'
}

geo_write_meta_json() {
	_ts="${1:-$(now_epoch)}"
	ensure_dir "$OPENSPLIT_GEO_DIR"
	_geo_build_meta_json "$_ts" | atomic_write_stdin "${OPENSPLIT_GEO_DIR}/meta.json"
}

# Print the "geo" JSON object matching docs/ARCHITECTURE.md §9
geo_get_meta_json() {
	_meta_file="${OPENSPLIT_GEO_DIR}/meta.json"
	_ts=0
	if [ -f "$_meta_file" ]; then
		_ts="$(awk -F: '/"last_updated"/ { gsub(/[^0-9]/, "", $2); if ($2 != "") { print $2; exit } }' "$_meta_file" 2>/dev/null || true)"
		[ -n "$_ts" ] || _ts=0
	fi
	_geo_build_meta_json "$_ts"
}

# ------------------------------------------------------------------------------
# dnsmasq-full nftset Generation (docs/ARCHITECTURE.md §6.3)
# ------------------------------------------------------------------------------

geo_detect_dnsmasq_dir() {
	# 1. Explicit test/env override
	if [ -n "${OPENSPLIT_DNSMASQ_DIR:-}" ]; then
		printf '%s\n' "$OPENSPLIT_DNSMASQ_DIR"
		return 0
	fi

	# 2. Explicit UCI global.dnsmasq_conf_dir (if not 'auto')
	_uci_dir="$(uci_get_option opensplit main dnsmasq_conf_dir "auto")"
	if [ -n "$_uci_dir" ] && [ "$_uci_dir" != "auto" ]; then
		printf '%s\n' "$_uci_dir"
		return 0
	fi

	# 3. OpenWrt 23.05 / 24.10 dhcp.@dnsmasq[0].confdir
	_dhcp_dir="$(os_uci -q get dhcp.@dnsmasq[0].confdir 2>/dev/null || true)"
	if [ -n "$_dhcp_dir" ]; then
		printf '%s\n' "$_dhcp_dir"
		return 0
	fi

	# 4. Inspect generated /var/etc/dnsmasq.conf.* for conf-dir=
	for _cfg in "${SYS_ROOT}/var/etc"/dnsmasq.conf.*; do
		[ -f "$_cfg" ] || continue
		_found="$(awk -F= '/^conf-dir=/ { sub(/,.*/, "", $2); if ($2 != "") { print $2; exit } }' "$_cfg" 2>/dev/null || true)"
		if [ -n "$_found" ]; then
			printf '%s\n' "$_found"
			return 0
		fi
	done

	# 5. Default fallback
	printf '%s/tmp/dnsmasq.d\n' "$SYS_ROOT"
	return 0
}

# Reload dnsmasq gracefully (respecting OPENSPLIT_DRY_RUN & OPENSPLIT_SYS_ROOT)
_geo_reload_dnsmasq() {
	if [ "${OPENSPLIT_DRY_RUN:-0}" = "1" ]; then
		log_debug "OPENSPLIT_DRY_RUN=1: skipping dnsmasq reload"
		return 0
	fi

	if [ -n "${OPENSPLIT_DNSMASQ_RELOAD_CMD:-}" ]; then
		sh -c "$OPENSPLIT_DNSMASQ_RELOAD_CMD" >/dev/null 2>&1 || true
		return 0
	fi

	if [ -x "${SYS_ROOT}/etc/init.d/dnsmasq" ]; then
		"${SYS_ROOT}/etc/init.d/dnsmasq" reload >/dev/null 2>&1 || true
		return 0
	fi

	# Avoid touching host init.d when testing under a fake SYS_ROOT
	if [ -z "$SYS_ROOT" ] && command -v killall >/dev/null 2>&1; then
		killall -HUP dnsmasq 2>/dev/null || true
	fi
	return 0
}

# Emit batched nftset lines (<= 8 domains per line AND <= 400 bytes per line)
# Args: <v4_set_name> <v6_set_name> (reads normalized domains from stdin)
_geo_emit_nftset_lines() {
	_set4="$1"
	_set6="$2"
	awk -v s4="$_set4" -v s6="$_set6" '
	BEGIN {
		suffix = "/4#inet#opensplit#" s4 ",6#inet#opensplit#" s6
		prefix = "nftset="
		max_doms = 8
		max_len = 400
		buf = ""
		cnt = 0
	}
	NF > 0 {
		d = $1
		if (d == "") next
		cand = buf "/" d
		if (cnt > 0 && (cnt >= max_doms || length(prefix) + length(cand) + length(suffix) > max_len)) {
			print prefix buf suffix
			buf = "/" d
			cnt = 1
		} else {
			buf = cand
			cnt++
		}
	}
	END {
		if (cnt > 0) {
			print prefix buf suffix
		}
	}
	'
}

# Generate <dnsmasq_conf_dir>/90-opensplit-geosite.conf atomically and reload if changed.
# Args: [reload_flag=1]
geo_generate_dnsmasq_conf() {
	_reload="${1:-1}"
	_conf_dir="$(geo_detect_dnsmasq_dir)"
	_conf_file="${_conf_dir}/90-opensplit-geosite.conf"

	if ! geo_check_dnsmasq_nftset; then
		log_warn "dnsmasq does not support nftset (install dnsmasq-full); skipping ${_conf_file}"
		if [ "${OPENSPLIT_DRY_RUN:-0}" != "1" ] && [ -f "$_conf_file" ]; then
			rm -f "$_conf_file" 2>/dev/null || true
		fi
		return 0
	fi

	ensure_dir "$_conf_dir"
	_tmp_conf="${_conf_file}.tmp.$$"

	{
		printf '# Auto-generated by OpenSplit - DO NOT EDIT\n'

		# 1. Referenced GeoSite tags (deduplicated across enabled rules)
		_geosite_tags="$(geo_collect_tags geosite)"
		if [ -n "$_geosite_tags" ]; then
			printf '%s\n' "$_geosite_tags" | while IFS= read -r _tag; do
				[ -n "$_tag" ] || continue
				_safe="$(geo_sanitize_tag "$_tag")"
				_dom_file="${OPENSPLIT_GEO_DIR}/geosite_${_safe}.domains"
				if [ -s "$_dom_file" ]; then
					_geo_emit_nftset_lines "geosite_${_safe}_v4" "geosite_${_safe}_v6" < "$_dom_file"
				fi
			done
		fi

		# 2. Per-rule inline domain lists (rule_<safe_rule_id>_dom_v4 / _v6)
		_rules="$(uci_list_sections opensplit rule)"
		if [ -n "$_rules" ]; then
			for _rule in $_rules; do
				_en="$(uci_get_bool opensplit "$_rule" enabled 1)"
				[ "$_en" = "1" ] || continue
				_doms="$(uci_get_list opensplit "$_rule" domain)"
				[ -n "$_doms" ] || continue
				_safe_rule="$(geo_sanitize_tag "$_rule")"
				printf '%s\n' "$_doms" \
					| _geo_normalize_geosite_awk \
					| _geo_emit_nftset_lines "rule_${_safe_rule}_dom_v4" "rule_${_safe_rule}_dom_v6"
			done
		fi
	} > "$_tmp_conf"

	_changed=1
	if [ -f "$_conf_file" ] && cmp -s "$_tmp_conf" "$_conf_file" 2>/dev/null; then
		_changed=0
	fi

	if [ "$_changed" = "1" ]; then
		mv -f "$_tmp_conf" "$_conf_file"
		log_info "Updated dnsmasq nftset config: ${_conf_file}"
		if [ "$_reload" = "1" ]; then
			_geo_reload_dnsmasq
		fi
	else
		rm -f "$_tmp_conf" 2>/dev/null || true
		log_debug "dnsmasq nftset config unchanged: ${_conf_file}"
	fi

	return 0
}

geo_remove_dnsmasq_conf() {
	_reload="${1:-1}"
	_conf_dir="$(geo_detect_dnsmasq_dir)"
	_conf_file="${_conf_dir}/90-opensplit-geosite.conf"
	if [ -f "$_conf_file" ]; then
		if [ "${OPENSPLIT_DRY_RUN:-0}" != "1" ]; then
			rm -f "$_conf_file" 2>/dev/null || true
			log_info "Removed dnsmasq nftset config: ${_conf_file}"
			if [ "$_reload" = "1" ]; then
				_geo_reload_dnsmasq
			fi
		else
			log_debug "OPENSPLIT_DRY_RUN=1: would remove ${_conf_file}"
		fi
	fi
	return 0
}

# ------------------------------------------------------------------------------
# nftables Element Formatter
# ------------------------------------------------------------------------------

# Format a normalized .v4 or .v6 CIDR file into comma-separated nftables elements.
# Outputs nothing if file is missing or empty.
geo_format_nft_elements() {
	_file="$1"
	if [ ! -s "$_file" ]; then
		return 0
	fi
	awk '
	BEGIN { count = 0; first = 1 }
	{
		sub(/\r$/, "")
		sub(/#.*/, "")
		gsub(/^[ \t]+|[ \t]+$/, "")
		if ($0 == "") next
		if (!first) {
			if (count % 8 == 0) {
				printf ",\n\t\t\t"
			} else {
				printf ", "
			}
		} else {
			printf "\t\t\t"
			first = 0
		}
		printf "%s", $0
		count++
	}
	END {
		if (count > 0) printf "\n"
	}
	' "$_file"
}

# ------------------------------------------------------------------------------
# Master Update Orchestrator (with Lockfile)
# ------------------------------------------------------------------------------

# Usage:
#   geo_update_all [force] [only_tag]
#   geo_update_all [--force] [--tag <tag>]
geo_update_all() {
	_force=1
	_only_tag=""

	while [ $# -gt 0 ]; do
		case "$1" in
			--force|-f)
				_force=1
				shift
				;;
			--no-force)
				_force=0
				shift
				;;
			--tag|-t)
				_only_tag="${2:-}"
				shift 2
				;;
			0|1)
				_force="$1"
				shift
				;;
			*)
				if [ -z "$_only_tag" ]; then
					_only_tag="$1"
				fi
				shift
				;;
		esac
	done

	ensure_dir "$OPENSPLIT_STATE_DIR"
	ensure_dir "$OPENSPLIT_GEO_DIR"

	if ! opensplit_lock geo_update 30; then
		log_warn "Another geo_update is already running (lock: ${OPENSPLIT_STATE_DIR}/geo_update.lock)"
		return 1
	fi

	# Ensure lock is always released
	_rc=0
	_updated_any=0
	_tags="$(geo_collect_tags all)"

	if [ -z "$_tags" ] && [ -z "$_only_tag" ]; then
		log_info "No GeoIP/GeoSite tags configured in enabled UCI rules"
		geo_write_meta_json "$(now_epoch)"
		geo_generate_dnsmasq_conf 1 || true
		opensplit_unlock geo_update
		return 0
	fi

	_fail_file="${OPENSPLIT_STATE_DIR}/.geo_update_fail.$$"
	: > "$_fail_file"

	if [ -n "$_tags" ]; then
		printf '%s\n' "$_tags" | while IFS=' ' read -r _type _raw_tag; do
			[ -n "$_type" ] && [ -n "$_raw_tag" ] || continue
			if [ -n "$_only_tag" ] && [ "$_raw_tag" != "$_only_tag" ] && [ "$(geo_sanitize_tag "$_raw_tag")" != "$_only_tag" ]; then
				continue
			fi
			if ! geo_update_tag "$_type" "$_raw_tag" "$_force"; then
				printf '%s:%s\n' "$_type" "$_raw_tag" >> "$_fail_file"
			fi
		done
	fi

	# If user passed --tag <tag> that isn't referenced in UCI yet, update both geoip & geosite if explicit?
	# Only if no UCI tags matched it.
	if [ -n "$_only_tag" ] && ! printf '%s\n' "$_tags" | grep -qF -- " ${_only_tag}"; then
		log_info "Tag '${_only_tag}' not in enabled UCI rules; updating as GeoIP & GeoSite if available"
		geo_update_tag geoip "$_only_tag" "$_force" || true
		geo_update_tag geosite "$_only_tag" "$_force" || true
	fi

	if [ -s "$_fail_file" ]; then
		_rc=1
	fi
	rm -f "$_fail_file" 2>/dev/null || true

	geo_write_meta_json "$(now_epoch)"
	geo_generate_dnsmasq_conf 1 || true

	opensplit_unlock geo_update
	return "$_rc"
}

# ------------------------------------------------------------------------------
# Direct CLI Entry Point (only when invoked directly as geo.sh)
# ------------------------------------------------------------------------------

case "$0" in
	*/geo.sh|geo.sh)
		_cmd="${1:-}"
		[ $# -gt 0 ] && shift
		case "$_cmd" in
			update|update-all)
				geo_update_all "$@"
				;;
			ensure)
				geo_ensure_files
				;;
			collect)
				geo_collect_tags "$@"
				;;
			dnsmasq)
				geo_generate_dnsmasq_conf "$@"
				;;
			meta)
				geo_get_meta_json
				;;
			format)
				geo_format_nft_elements "$@"
				;;
			*)
				printf 'Usage: %s {update|ensure|collect|dnsmasq|meta|format} [args...]\n' "$0" >&2
				exit 1
				;;
		esac
		;;
esac
