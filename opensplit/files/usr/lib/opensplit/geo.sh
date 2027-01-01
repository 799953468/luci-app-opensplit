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
			file:*|url:*|http://*|https://*)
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
		http://*|https://*)
			if [ "$_fallback" = "1" ]; then
				return 0
			fi
			printf '%s\n' "$_raw"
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
	_cache_key="${MOCK_DNSMASQ_NO_NFTSET:-0}|${PATH}"
	if [ "${_GEO_DNSMASQ_NFTSET_KEY:-}" = "$_cache_key" ]; then
		[ "${_GEO_DNSMASQ_NFTSET_VAL:-0}" = "1" ]
		return $?
	fi
	_GEO_DNSMASQ_NFTSET_KEY="$_cache_key"
	_GEO_DNSMASQ_NFTSET_VAL=0
	if ! command -v dnsmasq >/dev/null 2>&1; then
		return 1
	fi
	if dnsmasq --version 2>/dev/null | grep -qi 'nftset'; then
		_GEO_DNSMASQ_NFTSET_VAL=1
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
# Reuses cached <geo_dir>/meta.json when all data files, mirror, and nftset status are unchanged
# to avoid recounting 100k+ GeoSite lines on every watchdog / status cycle.
geo_get_meta_json() {
	_meta_file="${OPENSPLIT_GEO_DIR}/meta.json"
	_ts=0

	if [ -r "$_meta_file" ] && [ -s "$_meta_file" ]; then
		_stale=0
		_disk_keys=""
		if [ -d "$OPENSPLIT_GEO_DIR" ]; then
			for _f in "${OPENSPLIT_GEO_DIR}"/geoip_*.v4 "${OPENSPLIT_GEO_DIR}"/geoip_*.v6 "${OPENSPLIT_GEO_DIR}"/geosite_*.domains; do
				[ -f "$_f" ] || continue
				if [ "$_f" -nt "$_meta_file" ]; then
					_stale=1
					break
				fi
				_b="${_f##*/}"
				case "$_b" in
					geoip_*.v4)        _k="${_b%.v4}" ;;
					geoip_*.v6)        _k="${_b%.v6}" ;;
					geosite_*.domains) _k="${_b%.domains}" ;;
					*) continue ;;
				esac
				case " $_disk_keys " in
					*" $_k "*) ;;
					*) _disk_keys="${_disk_keys}${_disk_keys:+ }${_k}" ;;
				esac
			done
		fi

		if [ "$_stale" = "0" ]; then
			_want_mirror="$(geo_get_mirror)"
			_want_nftset="false"
			if geo_check_dnsmasq_nftset; then
				_want_nftset="true"
			fi
			if awk -v want_m="$_want_mirror" -v want_n="$_want_nftset" -v want_keys="$_disk_keys" '
				BEGIN {
					n = split(want_keys, arr, " ")
					want_cnt = 0
					for (i = 1; i <= n; i++) {
						if (arr[i] != "") {
							wk[arr[i]] = 1
							want_cnt++
						}
					}
					in_sets = 0
					got_cnt = 0
					ok_m = 0
					ok_n = 0
					bad_k = 0
				}
				/"mirror"[ \t]*:/ {
					s = $0
					sub(/.*"mirror"[ \t]*:[ \t]*"/, "", s)
					sub(/".*/, "", s)
					if (s == want_m) ok_m = 1
				}
				/"dnsmasq_nftset_supported"[ \t]*:/ {
					if (index($0, want_n) > 0) ok_n = 1
				}
				/"sets"[ \t]*:/ {
					in_sets = 1
					if (index($0, "{}") > 0) in_sets = 0
					next
				}
				in_sets && /^[ \t]*\}/ {
					in_sets = 0
					next
				}
				in_sets && /"[a-zA-Z0-9_]+"[ \t]*:/ {
					s = $0
					sub(/^[ \t]*"/, "", s)
					sub(/".*/, "", s)
					if (s in wk) {
						if (!(s in seen)) {
							seen[s] = 1
							got_cnt++
						}
					} else {
						bad_k = 1
					}
				}
				END {
					if (ok_m && ok_n && !bad_k && got_cnt == want_cnt) exit 0
					exit 1
				}
			' "$_meta_file" 2>/dev/null; then
				cat "$_meta_file"
				return 0
			fi
		fi

		_ts="$(awk -F: '/"last_updated"/ { gsub(/[^0-9]/, "", $2); if ($2 != "") { print $2; exit } }' "$_meta_file" 2>/dev/null || true)"
		[ -n "$_ts" ] || _ts=0
	fi

	_built="$(_geo_build_meta_json "$_ts")"
	if [ "${OPENSPLIT_DRY_RUN:-0}" != "1" ] && [ -d "$OPENSPLIT_GEO_DIR" ] && [ -w "$OPENSPLIT_GEO_DIR" ]; then
		printf '%s\n' "$_built" | atomic_write_stdin "$_meta_file" 2>/dev/null || true
	fi
	printf '%s\n' "$_built"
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

# Ensure dnsmasq drop-in files are world-readable (0644) even when invoked from
# rpcd/procd under a restrictive umask (e.g. 0077), because OpenWrt dnsmasq runs
# as non-root user 'dnsmasq' inside ujail without CAP_DAC_OVERRIDE.
# Returns 0 if permissions were tightened/repaired (caller should restart dnsmasq),
# or 1 if file was already readable by non-root users.
_geo_ensure_world_readable() {
	_f="$1"
	[ -f "$_f" ] || return 1
	_mode="$(ls -ld "$_f" 2>/dev/null | awk '{print $1}')"
	case "$_mode" in
		-r??r??r??*)
			return 1
			;;
		*)
			chmod 0644 "$_f" 2>/dev/null || true
			return 0
			;;
	esac
}

# Restart dnsmasq so conf-dir drop-ins (90/91) are re-read (SIGHUP/'reload' does
# NOT re-parse conf-dir when main dnsmasq.conf is unchanged under OpenWrt ujail).
_geo_reload_dnsmasq() {
	if [ "${OPENSPLIT_DRY_RUN:-0}" = "1" ]; then
		log_debug "OPENSPLIT_DRY_RUN=1: skipping dnsmasq restart"
		return 0
	fi

	if [ -n "${OPENSPLIT_DNSMASQ_RELOAD_CMD:-}" ]; then
		sh -c "$OPENSPLIT_DNSMASQ_RELOAD_CMD" >/dev/null 2>&1 || true
		return 0
	fi

	if [ -x "${SYS_ROOT}/etc/init.d/dnsmasq" ]; then
		"${SYS_ROOT}/etc/init.d/dnsmasq" restart >/dev/null 2>&1 || true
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

# Generate <dnsmasq_conf_dir>/90-opensplit-geosite.conf (nftset) atomically.
# Sets _GEO_NFTSET_CHANGED=1 if file was created/modified/removed.
_geo_generate_nftset_conf() {
	_conf_dir="$(geo_detect_dnsmasq_dir)"
	_conf_file="${_conf_dir}/90-opensplit-geosite.conf"
	_GEO_NFTSET_CHANGED=0

	if ! geo_check_dnsmasq_nftset; then
		log_warn "dnsmasq does not support nftset (install dnsmasq-full); skipping ${_conf_file}"
		if [ "${OPENSPLIT_DRY_RUN:-0}" != "1" ] && [ -f "$_conf_file" ]; then
			rm -f "$_conf_file" 2>/dev/null || true
			_GEO_NFTSET_CHANGED=1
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

	chmod 0644 "$_tmp_conf" 2>/dev/null || true

	_changed=1
	if [ -f "$_conf_file" ] && cmp -s "$_tmp_conf" "$_conf_file" 2>/dev/null; then
		_changed=0
	fi

	if [ "$_changed" = "1" ]; then
		mv -f "$_tmp_conf" "$_conf_file"
		chmod 0644 "$_conf_file" 2>/dev/null || true
		_GEO_NFTSET_CHANGED=1
		log_info "Updated dnsmasq nftset config: ${_conf_file}"
	else
		rm -f "$_tmp_conf" 2>/dev/null || true
		if _geo_ensure_world_readable "$_conf_file"; then
			_GEO_NFTSET_CHANGED=1
			log_info "Fixed permissions (0644) on dnsmasq nftset config: ${_conf_file}"
		else
			log_debug "dnsmasq nftset config unchanged: ${_conf_file}"
		fi
	fi

	return 0
}

# ------------------------------------------------------------------------------
# DNS Gateway Split-Routing (`91-opensplit-dns.conf`)
# ------------------------------------------------------------------------------

_geo_ensure_route_loaded() {
	_reuse="${1:-0}"
	if ! command -v route_load_gateways >/dev/null 2>&1; then
		if [ -r "${OPENSPLIT_LIB_DIR}/route.sh" ]; then
			. "${OPENSPLIT_LIB_DIR}/route.sh"
		else
			return 1
		fi
	fi
	if [ "$_reuse" = "1" ] && [ -n "${GW_IDS:-}" ]; then
		return 0
	fi
	route_load_gateways
	return 0
}

# Sort enabled UCI rules by ascending priority (tie-breaker: UCI order)
_geo_sorted_enabled_rules() {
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

# Return 0 if a rule should participate in global dnsmasq domain split-routing
# (has geosite/domain selectors and no per-client src/port/icmp restrictions).
_geo_rule_applies_to_dns() {
	_r="$1"
	_r_gs="$(uci_get_list opensplit "$_r" geosite)"
	_r_dom="$(uci_get_list opensplit "$_r" domain)"
	if [ -z "$_r_gs" ] && [ -z "$_r_dom" ]; then
		return 1
	fi

	_r_proto="$(uci_get_option opensplit "$_r" proto all)"
	if [ "$_r_proto" = "icmp" ]; then
		return 1
	fi
	if [ -n "$(uci_get_list opensplit "$_r" dst_port)" ]; then
		return 1
	fi
	if [ -n "$(uci_get_list opensplit "$_r" src_mac)" ] \
		|| [ -n "$(uci_get_list opensplit "$_r" src_ip)" ] \
		|| [ -n "$(uci_get_list opensplit "$_r" src_ip6)" ]; then
		return 1
	fi
	return 0
}

# Extract nameservers from a resolv.conf file (one IP per line)
_geo_parse_resolv_file() {
	_rf="$1"
	[ -r "$_rf" ] || return 0
	awk '
		/^[ \t]*nameserver[ \t]+/ {
			ip = $2
			sub(/#.*$/, "", ip)
			sub(/\r$/, "", ip)
			if (ip != "") print ip
		}
	' "$_rf" 2>/dev/null || true
}

# Resolve direct WAN DNS servers (normalized dnsmasq format: <ip>[%<dev>]#<port>, one per line).
# Priority:
#   1. Explicit UCI `opensplit.main.direct_dns` list
#   2. Auto-detected WAN DNS from /tmp/resolv.conf.d/resolv.conf.auto, /tmp/resolv.conf.auto,
#      ubus network.interface.<wan/wan6> status, or unqualified dhcp.@dnsmasq[0].server
# Filters out loopback and any configured OpenSplit gateway IPs to prevent loops.
geo_resolve_direct_dns() {
	_gw_excl=" "
	for _gw in ${GW_IDS:-}; do
		_g4="$(gw_var "$_gw" IPV4 2>/dev/null || true)"
		_g6="$(gw_var "$_gw" IPV6 2>/dev/null || true)"
		[ -n "$_g4" ] && _gw_excl="${_gw_excl}${_g4} "
		[ -n "$_g6" ] && _gw_excl="${_gw_excl}$(printf '%s' "$_g6" | tr 'A-F' 'a-f') "
	done

	_explicit="$(uci_get_list opensplit main direct_dns)"
	if [ -n "$_explicit" ]; then
		printf '%s\n' "$_explicit" | while IFS= read -r _srv; do
			[ -n "$_srv" ] || continue
			_norm="$(normalize_dns_server "$_srv" 2>/dev/null || true)"
			if [ -n "$_norm" ]; then
				printf '%s\n' "$_norm"
			else
				log_warn "Ignoring invalid direct_dns entry: ${_srv}"
			fi
		done | awk '!seen[$0]++'
		return 0
	fi

	# Auto-detect WAN DNS from OpenWrt resolv.conf.auto
	_cands=""
	for _rf in "${SYS_ROOT}/tmp/resolv.conf.d/resolv.conf.auto" "${SYS_ROOT}/tmp/resolv.conf.auto"; do
		_found="$(_geo_parse_resolv_file "$_rf")"
		if [ -n "$_found" ]; then
			_cands="${_cands}${_cands:+
}${_found}"
			break
		fi
	done

	# Supplement via ubus WAN/WAN6 status if resolv.conf.auto yielded nothing
	if [ -z "$_cands" ] && command -v ubus >/dev/null 2>&1; then
		_wans="$(uci_get_list opensplit main wan_ifaces) $(uci_get_list opensplit main wan6_ifaces)"
		for _wif in $_wans; do
			[ -n "$_wif" ] || continue
			_uj="$(ubus call "network.interface.${_wif}" status 2>/dev/null || true)"
			[ -n "$_uj" ] || continue
			_udns="$(printf '%s\n' "$_uj" | awk '
				/"dns-server"[ \t]*:/ { in_dns = 1; next }
				in_dns && /\]/ { in_dns = 0; next }
				in_dns {
					s = $0
					while (match(s, /"[0-9a-fA-F.:]+"/)) {
						ip = substr(s, RSTART + 1, RLENGTH - 2)
						if (ip != "") print ip
						s = substr(s, RSTART + RLENGTH)
					}
				}
			')"
			if [ -n "$_udns" ]; then
				_cands="${_cands}${_cands:+
}${_udns}"
			fi
		done
	fi

	# Final fallback: unqualified dhcp.@dnsmasq[0].server entries
	if [ -z "$_cands" ]; then
		_dsrvs="$(uci_get_list dhcp '@dnsmasq[0]' server 2>/dev/null || true)"
		if [ -n "$_dsrvs" ]; then
			_cands="$(printf '%s\n' "$_dsrvs" | awk 'index($0, "/") == 0 { print $0 }')"
		fi
	fi

	[ -n "$_cands" ] || return 0

	printf '%s\n' "$_cands" | while IFS= read -r _srv; do
		[ -n "$_srv" ] || continue
		_norm="$(normalize_dns_server "$_srv" 2>/dev/null || true)"
		[ -n "$_norm" ] || continue
		_ip="${_norm%#*}"
		_ip="${_ip%%\%*}"
		case "$_ip" in
			127.*|0.0.0.0|::|::1) continue ;;
		esac
		case "$_gw_excl" in
			*" ${_ip} "*) continue ;;
		esac
		printf '%s\n' "$_norm"
	done | awk '!seen[$0]++'
}

# Resolve effective DNS server for a target gateway (honoring live failover state).
# Sets globals _GEO_DNS_EFF_GW ("<gw_id>" or "direct") and _GEO_DNS_SERVER ("<ip>[%dev]#<port>" or "").
geo_resolve_gw_dns() {
	_target_gw="$1"
	_GEO_DNS_EFF_GW="direct"
	_GEO_DNS_SERVER=""

	if [ -z "$_target_gw" ] || [ "$_target_gw" = "direct" ]; then
		return 0
	fi

	_eff4="$(route_resolve_effective_gateway "$_target_gw" v4)"
	_eff6="$(route_resolve_effective_gateway "$_target_gw" v6)"

	# Prefer active IPv4 effective gateway (DNS over IPv4 answers both A and AAAA queries)
	if [ "$_eff4" != "direct" ]; then
		_dev4="$(gw_var "$_eff4" IFACE_DEV)"
		_cfg_dns="$(gw_var "$_eff4" DNS_SERVER)"
		if [ -n "$_cfg_dns" ]; then
			_dfam="$(dns_server_family "$_cfg_dns" "$_dev4" 2>/dev/null || true)"
			if [ "$_dfam" = "v4" ]; then
				_GEO_DNS_EFF_GW="$_eff4"
				_GEO_DNS_SERVER="$_cfg_dns"
				return 0
			elif [ "$_dfam" = "v6" ] && [ "$_eff6" = "$_eff4" ]; then
				_GEO_DNS_EFF_GW="$_eff4"
				_GEO_DNS_SERVER="$_cfg_dns"
				return 0
			fi
		fi
		_g4="$(gw_var "$_eff4" IPV4)"
		if [ -n "$_g4" ]; then
			_GEO_DNS_EFF_GW="$_eff4"
			_GEO_DNS_SERVER="${_g4}#53"
			return 0
		fi
	fi

	# Fallback to active IPv6 effective gateway (IPv6-only gateway or v4 failed over while v6 is UP)
	if [ "$_eff6" != "direct" ]; then
		_dev6="$(gw_var "$_eff6" IFACE_DEV)"
		_cfg_dns6="$(gw_var "$_eff6" DNS_SERVER)"
		if [ -n "$_cfg_dns6" ]; then
			_dfam6="$(dns_server_family "$_cfg_dns6" "$_dev6" 2>/dev/null || true)"
			if [ "$_dfam6" = "v6" ]; then
				_GEO_DNS_EFF_GW="$_eff6"
				_GEO_DNS_SERVER="$_cfg_dns6"
				return 0
			fi
		fi
		_g6="$(gw_var "$_eff6" IPV6)"
		if [ -n "$_g6" ]; then
			_norm6="$(normalize_dns_server "$_g6" "$_dev6" 2>/dev/null || true)"
			if [ -n "$_norm6" ]; then
				_GEO_DNS_EFF_GW="$_eff6"
				_GEO_DNS_SERVER="$_norm6"
				return 0
			fi
		fi
	fi

	return 0
}

# Generate <dnsmasq_conf_dir>/91-opensplit-dns.conf atomically and reload dnsmasq if changed.
# Sets _GEO_DNS_CHANGED=1 if file changed or was removed.
# Args: [reload_flag=1]
geo_generate_dns_conf() {
	_reload="${1:-1}"
	_GEO_DNS_CHANGED=0
	_conf_dir="$(geo_detect_dnsmasq_dir)"
	_conf_file="${_conf_dir}/91-opensplit-dns.conf"

	_dns_split="$(uci_get_bool opensplit main dns_split 1)"
	if [ "$_dns_split" != "1" ]; then
		if [ -f "$_conf_file" ]; then
			if [ "${OPENSPLIT_DRY_RUN:-0}" != "1" ]; then
				rm -f "$_conf_file" 2>/dev/null || true
				_GEO_DNS_CHANGED=1
				log_info "DNS split-routing disabled; removed ${_conf_file}"
				if [ "$_reload" = "1" ]; then
					_geo_reload_dnsmasq
				fi
			fi
		fi
		return 0
	fi

	if ! _geo_ensure_route_loaded 1; then
		log_warn "route.sh unavailable; skipping DNS split-routing config generation"
		return 0
	fi

	_direct_dns_lines="$(geo_resolve_direct_dns)"
	_direct_dns_csv="$(printf '%s\n' "$_direct_dns_lines" | awk 'NF > 0 { if (out != "") out = out " "; out = out $1 } END { printf "%s", out }')"

	# Resolve effective default DNS policy
	_def_mode="direct"
	_def_eff_gw="direct"
	_def_srv=""
	if [ "$OPENSPLIT_DEFAULT_POLICY" != "direct" ] && [ "$(gw_var "$OPENSPLIT_DEFAULT_POLICY" ENABLED)" = "1" ]; then
		geo_resolve_gw_dns "$OPENSPLIT_DEFAULT_POLICY"
		if [ "$_GEO_DNS_EFF_GW" != "direct" ] && [ -n "$_GEO_DNS_SERVER" ]; then
			_def_mode="gateway"
			_def_eff_gw="$_GEO_DNS_EFF_GW"
			_def_srv="$_GEO_DNS_SERVER"
		fi
	fi

	_rules="$(_geo_sorted_enabled_rules)"

	# Determine if any enabled DNS-applicable rule effectively routes to a gateway
	_has_gw_dns_rule=0
	for _r in $_rules; do
		_geo_rule_applies_to_dns "$_r" || continue
		_act="$(uci_get_option opensplit "$_r" action gateway)"
		if [ "$_act" = "gateway" ]; then
			_rgw="$(uci_get_option opensplit "$_r" gateway "")"
			if [ -n "$_rgw" ] && [ "$(gw_var "$_rgw" ENABLED)" = "1" ]; then
				geo_resolve_gw_dns "$_rgw"
				if [ "$_GEO_DNS_EFF_GW" != "direct" ] && [ -n "$_GEO_DNS_SERVER" ]; then
					_has_gw_dns_rule=1
					break
				fi
			fi
		fi
	done

	ensure_dir "$_conf_dir"
	_tmp_conf="${_conf_file}.tmp.$$"

	_explicit_direct_dns="$(uci_get_list opensplit main direct_dns)"

	{
		printf '# Auto-generated by OpenSplit DNS Split-Routing - DO NOT EDIT\n'
		if [ "$_def_mode" = "gateway" ]; then
			printf '# Default DNS policy: %s (effective: %s) -> %s\n' "$OPENSPLIT_DEFAULT_POLICY" "$_def_eff_gw" "$_def_srv"
			printf 'no-resolv\n'
			printf 'server=%s\n' "$_def_srv"
		else
			printf '# Default DNS policy: direct (system WAN resolv.conf)\n'
			if [ -n "$_explicit_direct_dns" ] && [ -n "$_direct_dns_lines" ]; then
				printf '%s\n' "$_direct_dns_lines" | while IFS= read -r _dsrv; do
					[ -n "$_dsrv" ] && printf 'server=%s\n' "$_dsrv"
				done
			fi
		fi

		# Priority-ordered domain deduplication and batched server= emitter.
		# When default policy is direct, pre-index gateway domains (GWDOM|) so
		# direct rules only emit overlapping exact/subdomain entries (using '#'),
		# avoiding hundreds of thousands of redundant dnsmasq server= records.
		(
			if [ "$_def_mode" = "direct" ] && [ "$_has_gw_dns_rule" = "1" ]; then
				for _r in $_rules; do
					_geo_rule_applies_to_dns "$_r" || continue
					_act="$(uci_get_option opensplit "$_r" action gateway)"
					[ "$_act" = "gateway" ] || continue
					_rgw="$(uci_get_option opensplit "$_r" gateway "")"
					[ -n "$_rgw" ] && [ "$(gw_var "$_rgw" ENABLED)" = "1" ] || continue
					geo_resolve_gw_dns "$_rgw"
					[ "$_GEO_DNS_EFF_GW" != "direct" ] && [ -n "$_GEO_DNS_SERVER" ] || continue

					uci_get_list opensplit "$_r" geosite | while IFS= read -r _tag; do
						[ -n "$_tag" ] || continue
						_safe="$(geo_sanitize_tag "$_tag")"
						_dom_file="${OPENSPLIT_GEO_DIR}/geosite_${_safe}.domains"
						if [ -s "$_dom_file" ]; then
							awk 'NF > 0 { print "GWDOM|" $1 }' "$_dom_file"
						fi
					done

					_doms="$(uci_get_list opensplit "$_r" domain)"
					if [ -n "$_doms" ]; then
						printf '%s\n' "$_doms" | _geo_normalize_geosite_awk | awk 'NF > 0 { print "GWDOM|" $1 }'
					fi
				done
			fi

			for _r in $_rules; do
				_geo_rule_applies_to_dns "$_r" || continue
				_act="$(uci_get_option opensplit "$_r" action gateway)"
				_emit_mode="CLAIM"
				_upstreams=""

				if [ "$_act" = "gateway" ]; then
					_rgw="$(uci_get_option opensplit "$_r" gateway "")"
					if [ -z "$_rgw" ] || [ "$(gw_var "$_rgw" ENABLED)" != "1" ]; then
						continue
					fi
					geo_resolve_gw_dns "$_rgw"
					if [ "$_GEO_DNS_EFF_GW" != "direct" ] && [ -n "$_GEO_DNS_SERVER" ]; then
						_emit_mode="EMIT"
						_upstreams="$_GEO_DNS_SERVER"
					else
						# Gateway and all fallbacks are DOWN -> failover rule's DNS to direct
						_act="direct"
					fi
				fi

				if [ "$_act" = "direct" ]; then
					if [ "$_def_mode" = "gateway" ]; then
						if [ -n "$_direct_dns_csv" ]; then
							_emit_mode="EMIT"
							_upstreams="$_direct_dns_csv"
						else
							log_warn "No direct WAN DNS found (configure direct_dns or wait for WAN resolv.conf.auto); direct DNS rule '${_r}' temporarily follows default DNS"
							_emit_mode="CLAIM"
						fi
					else
						# Default is direct: only emit explicit '#' overrides for domains
						# that overlap (exact or subdomain) with a gateway rule's domains.
						if [ "$_has_gw_dns_rule" = "1" ]; then
							_emit_mode="EMIT_OVERLAP"
							_upstreams="#"
						else
							_emit_mode="CLAIM"
						fi
					fi
				fi

				printf 'TARGET|%s|%s|%s\n' "$_r" "$_emit_mode" "$_upstreams"

				# Stream GeoSite domains for this rule
				uci_get_list opensplit "$_r" geosite | while IFS= read -r _tag; do
					[ -n "$_tag" ] || continue
					_safe="$(geo_sanitize_tag "$_tag")"
					_dom_file="${OPENSPLIT_GEO_DIR}/geosite_${_safe}.domains"
					if [ -s "$_dom_file" ]; then
						awk 'NF > 0 { print "D|" $1 }' "$_dom_file"
					fi
				done

				# Stream inline custom domains for this rule
				_doms="$(uci_get_list opensplit "$_r" domain)"
				if [ -n "$_doms" ]; then
					printf '%s\n' "$_doms" | _geo_normalize_geosite_awk | awk 'NF > 0 { print "D|" $1 }'
				fi
			done
		) | awk -F'|' '
		function overlaps_gw(dom,    p, idx) {
			if (dom in gw_doms) return 1
			p = dom
			while ((idx = index(p, ".")) > 0) {
				p = substr(p, idx + 1)
				if (p in gw_doms) return 1
			}
			return 0
		}
		function flush_batch(    i) {
			if (cnt > 0 && (cur_mode == "EMIT" || cur_mode == "EMIT_OVERLAP") && n_srvs > 0) {
				if (!hdr_printed) {
					printf "# rule: %s -> %s\n", cur_rule, cur_upstreams
					hdr_printed = 1
				}
				for (i = 1; i <= n_srvs; i++) {
					print "server=" buf "/" srvs[i]
				}
			}
			buf = ""
			cnt = 0
		}
		BEGIN {
			max_doms = 8
			max_len = 400
			cur_mode = "CLAIM"
			cur_upstreams = ""
			hdr_printed = 0
			n_srvs = 0
			max_srv_len = 0
			buf = ""
			cnt = 0
		}
		$1 == "GWDOM" {
			if ($2 != "") gw_doms[$2] = 1
			next
		}
		$1 == "TARGET" {
			flush_batch()
			cur_rule = $2
			cur_mode = $3
			cur_upstreams = $4
			hdr_printed = 0
			n_srvs = split($4, srvs, " ")
			max_srv_len = 0
			for (i = 1; i <= n_srvs; i++) {
				if (length(srvs[i]) > max_srv_len) max_srv_len = length(srvs[i])
			}
			next
		}
		$1 == "D" {
			d = $2
			if (d == "" || (d in seen)) next
			seen[d] = 1
			if (n_srvs <= 0) next
			if (cur_mode == "CLAIM") next
			if (cur_mode == "EMIT_OVERLAP" && !overlaps_gw(d)) next
			cand = buf "/" d
			# "server=" (7) + cand + "/" (1) + max_srv_len
			if (cnt > 0 && (cnt >= max_doms || 7 + length(cand) + 1 + max_srv_len > max_len)) {
				flush_batch()
				buf = "/" d
				cnt = 1
			} else {
				buf = cand
				cnt++
			}
		}
		END {
			flush_batch()
		}
		'
	} > "$_tmp_conf"

	chmod 0644 "$_tmp_conf" 2>/dev/null || true

	_changed=1
	if [ -f "$_conf_file" ] && cmp -s "$_tmp_conf" "$_conf_file" 2>/dev/null; then
		_changed=0
	fi

	if [ "$_changed" = "1" ]; then
		mv -f "$_tmp_conf" "$_conf_file"
		chmod 0644 "$_conf_file" 2>/dev/null || true
		_GEO_DNS_CHANGED=1
		log_info "Updated dnsmasq DNS split-routing config: ${_conf_file}"
		if [ "$_reload" = "1" ]; then
			_geo_reload_dnsmasq
		fi
	else
		rm -f "$_tmp_conf" 2>/dev/null || true
		if _geo_ensure_world_readable "$_conf_file"; then
			_GEO_DNS_CHANGED=1
			log_info "Fixed permissions (0644) on dnsmasq DNS split-routing config: ${_conf_file}"
			if [ "$_reload" = "1" ]; then
				_geo_reload_dnsmasq
			fi
		else
			log_debug "dnsmasq DNS split-routing config unchanged: ${_conf_file}"
		fi
	fi

	return 0
}

# Print DNS split-routing runtime summary JSON object for state.json
geo_get_dns_summary_json() {
	_dns_split="$(uci_get_bool opensplit main dns_split 1)"
	_conf_dir="$(geo_detect_dnsmasq_dir)"
	_conf_file="${_conf_dir}/91-opensplit-dns.conf"

	if [ "$_dns_split" != "1" ]; then
		printf '{"enabled":false,"default_mode":"direct","default_gateway":"","default_server":"","direct_servers":[],"conf_file":%s}' \
			"$(json_str "$_conf_file")"
		return 0
	fi

	_geo_ensure_route_loaded 1 >/dev/null 2>&1 || true

	_def_mode="direct"
	_def_gw=""
	_def_srv=""
	if [ "${OPENSPLIT_DEFAULT_POLICY:-direct}" != "direct" ] && [ "$(gw_var "$OPENSPLIT_DEFAULT_POLICY" ENABLED 2>/dev/null || echo 0)" = "1" ]; then
		geo_resolve_gw_dns "$OPENSPLIT_DEFAULT_POLICY"
		if [ "$_GEO_DNS_EFF_GW" != "direct" ] && [ -n "$_GEO_DNS_SERVER" ]; then
			_def_mode="gateway"
			_def_gw="$_GEO_DNS_EFF_GW"
			_def_srv="$_GEO_DNS_SERVER"
		fi
	fi

	_dir_json=""
	_direct_dns_lines="$(geo_resolve_direct_dns)"
	if [ -n "$_direct_dns_lines" ]; then
		for _ds in $_direct_dns_lines; do
			[ -n "$_ds" ] || continue
			_dir_json="${_dir_json}${_dir_json:+,}$(json_str "$_ds")"
		done
	fi

	printf '{"enabled":true,"default_mode":%s,"default_gateway":%s,"default_server":%s,"direct_servers":[%s],"conf_file":%s}' \
		"$(json_str "$_def_mode")" \
		"$(json_str "$_def_gw")" \
		"$(json_str "$_def_srv")" \
		"$_dir_json" \
		"$(json_str "$_conf_file")"
}

# Resolve which DNS upstream OpenSplit routes queries for a given domain ($1) to.
# Prints a human-readable upstream descriptor (e.g. "10.10.10.2#53 (gw_main)" or "direct (223.5.5.5#53)").
geo_resolve_domain_dns() {
	_dom="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
	_dns_split="$(uci_get_bool opensplit main dns_split 1)"
	if [ "$_dns_split" != "1" ]; then
		echo "disabled"
		return 0
	fi

	_geo_ensure_route_loaded 1 >/dev/null 2>&1 || true

	_direct_dns_lines="$(geo_resolve_direct_dns)"
	_direct_disp="$(printf '%s\n' "$_direct_dns_lines" | awk 'NF > 0 { if (out != "") out = out ", "; out = out $1 } END { printf "%s", out }')"
	[ -n "$_direct_disp" ] || _direct_disp="system resolv.conf"

	_rules="$(_geo_sorted_enabled_rules)"
	for _r in $_rules; do
		_geo_rule_applies_to_dns "$_r" || continue
		_hit=0
		for _d in $(uci_get_list opensplit "$_r" domain); do
			_dl="$(printf '%s' "$_d" | tr 'A-Z' 'a-z')"
			if [ "$_dom" = "$_dl" ]; then
				_hit=1; break
			fi
			case "$_dom" in
				*".${_dl}") _hit=1; break ;;
			esac
		done
		if [ "$_hit" = "0" ]; then
			for _tag in $(uci_get_list opensplit "$_r" geosite); do
				_safe="$(geo_sanitize_tag "$_tag")"
				_dom_file="${OPENSPLIT_GEO_DIR}/geosite_${_safe}.domains"
				[ -r "$_dom_file" ] && [ -s "$_dom_file" ] || continue
				if awk -v dom="$_dom" '
					{
						gsub(/\r/, "")
						s = tolower($0)
						if (s == "" || substr(s, 1, 1) == "#") next
						if (dom == s) { f = 1; exit 0 }
						suf = "." s
						if (length(dom) > length(suf) && substr(dom, length(dom) - length(suf) + 1) == suf) { f = 1; exit 0 }
					}
					END { exit (f ? 0 : 1) }
				' "$_dom_file"; then
					_hit=1; break
				fi
			done
		fi

		if [ "$_hit" = "1" ]; then
			_act="$(uci_get_option opensplit "$_r" action gateway)"
			if [ "$_act" = "gateway" ]; then
				_rgw="$(uci_get_option opensplit "$_r" gateway "")"
				if [ -n "$_rgw" ] && [ "$(gw_var "$_rgw" ENABLED)" = "1" ]; then
					geo_resolve_gw_dns "$_rgw"
					if [ "$_GEO_DNS_EFF_GW" != "direct" ] && [ -n "$_GEO_DNS_SERVER" ]; then
						printf '%s (%s)\n' "$_GEO_DNS_SERVER" "$_GEO_DNS_EFF_GW"
						return 0
					fi
				fi
			fi
			printf 'direct (%s)\n' "$_direct_disp"
			return 0
		fi
	done

	# Default policy
	if [ "${OPENSPLIT_DEFAULT_POLICY:-direct}" != "direct" ] && [ "$(gw_var "$OPENSPLIT_DEFAULT_POLICY" ENABLED)" = "1" ]; then
		geo_resolve_gw_dns "$OPENSPLIT_DEFAULT_POLICY"
		if [ "$_GEO_DNS_EFF_GW" != "direct" ] && [ -n "$_GEO_DNS_SERVER" ]; then
			printf '%s (%s)\n' "$_GEO_DNS_SERVER" "$_GEO_DNS_EFF_GW"
			return 0
		fi
	fi

	printf 'direct (%s)\n' "$_direct_disp"
	return 0
}

# Generate both dnsmasq drop-ins (90-opensplit-geosite.conf + 91-opensplit-dns.conf)
# atomically and reload dnsmasq ONCE if either file changed.
# Args: [reload_flag=1]
geo_generate_dnsmasq_conf() {
	_both_reload="${1:-1}"
	_GEO_NFTSET_CHANGED=0
	_GEO_DNS_CHANGED=0

	_geo_generate_nftset_conf
	geo_generate_dns_conf 0

	if [ "$_both_reload" = "1" ] && { [ "$_GEO_NFTSET_CHANGED" = "1" ] || [ "$_GEO_DNS_CHANGED" = "1" ]; }; then
		_geo_reload_dnsmasq
	fi

	return 0
}

geo_remove_dnsmasq_conf() {
	_reload="${1:-1}"
	_conf_dir="$(geo_detect_dnsmasq_dir)"
	_removed=0
	for _cf in "${_conf_dir}/90-opensplit-geosite.conf" "${_conf_dir}/91-opensplit-dns.conf"; do
		if [ -f "$_cf" ]; then
			if [ "${OPENSPLIT_DRY_RUN:-0}" != "1" ]; then
				rm -f "$_cf" 2>/dev/null || true
				log_info "Removed dnsmasq config: ${_cf}"
				_removed=1
			else
				log_debug "OPENSPLIT_DRY_RUN=1: would remove ${_cf}"
			fi
		fi
	done
	if [ "$_removed" = "1" ] && [ "$_reload" = "1" ]; then
		_geo_reload_dnsmasq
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
			dns)
				geo_generate_dns_conf "$@"
				;;
			meta)
				geo_get_meta_json
				;;
			format)
				geo_format_nft_elements "$@"
				;;
			*)
				printf 'Usage: %s {update|ensure|collect|dnsmasq|dns|meta|format} [args...]\n' "$0" >&2
				exit 1
				;;
		esac
		;;
esac
