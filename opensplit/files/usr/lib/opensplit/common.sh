#!/bin/sh
# OpenSplit common helpers (POSIX sh / BusyBox ash compatible)
# Environment overrides, structured logging, UCI helpers, strict validators,
# atomic file writes, JSON helpers, locking, and interface resolution.

# Guard against duplicate sourcing unless forced
if [ "${_OPENSPLIT_COMMON_LOADED:-0}" = "1" ] && [ "${OPENSPLIT_RELOAD_COMMON:-0}" != "1" ]; then
	return 0 2>/dev/null || exit 0
fi
_OPENSPLIT_COMMON_LOADED=1

OPENSPLIT_VERSION="1.0.0"

# Authoritative environment overrides (see docs/ARCHITECTURE.md §2.2)
OPENSPLIT_LIB_DIR="${OPENSPLIT_LIB_DIR:-/usr/lib/opensplit}"
OPENSPLIT_STATE_DIR="${OPENSPLIT_STATE_DIR:-/var/run/opensplit}"
OPENSPLIT_DEFAULT_GEO_DIR="/etc/opensplit/geo"
if [ -z "${_OPENSPLIT_GEO_DIR_FROM_ENV:-}" ]; then
	if [ -n "${OPENSPLIT_GEO_DIR:-}" ]; then
		_OPENSPLIT_GEO_DIR_FROM_ENV=1
	else
		_OPENSPLIT_GEO_DIR_FROM_ENV=0
	fi
fi
OPENSPLIT_GEO_DIR="${OPENSPLIT_GEO_DIR:-$OPENSPLIT_DEFAULT_GEO_DIR}"
OPENSPLIT_SYS_ROOT="${OPENSPLIT_SYS_ROOT:-/}"
OPENSPLIT_UCI_CONF_DIR="${OPENSPLIT_UCI_CONF_DIR:-/etc/config}"
OPENSPLIT_DNSMASQ_DIR="${OPENSPLIT_DNSMASQ_DIR:-}"
OPENSPLIT_BIN_PATH="${OPENSPLIT_BIN_PATH:-}"
OPENSPLIT_DRY_RUN="${OPENSPLIT_DRY_RUN:-0}"

# Normalized SYS_ROOT without trailing slash (empty string when root is "/")
case "$OPENSPLIT_SYS_ROOT" in
	/)
		SYS_ROOT=""
		;;
	*/)
		SYS_ROOT="${OPENSPLIT_SYS_ROOT%/}"
		;;
	*)
		SYS_ROOT="$OPENSPLIT_SYS_ROOT"
		;;
esac

# Prepend OPENSPLIT_BIN_PATH to PATH once for mock binaries in automated tests
if [ -n "$OPENSPLIT_BIN_PATH" ]; then
	case "$OPENSPLIT_BIN_PATH" in
		[A-Za-z]:*)
			if command -v cygpath >/dev/null 2>&1; then
				OPENSPLIT_BIN_PATH="$(cygpath -u "$OPENSPLIT_BIN_PATH")"
			fi
			;;
	esac
	case ":$PATH:" in
		*":$OPENSPLIT_BIN_PATH:"*) ;;
		*) PATH="${OPENSPLIT_BIN_PATH}:${PATH}" ;;
	esac
	export PATH
fi

OPENSPLIT_LOG_LEVEL="${OPENSPLIT_LOG_LEVEL:-info}"

# ------------------------------------------------------------------------------
# Logging
# ------------------------------------------------------------------------------

_log_level_num() {
	case "$1" in
		error) echo 1 ;;
		warn)  echo 2 ;;
		info)  echo 3 ;;
		debug) echo 4 ;;
		*)     echo 3 ;;
	esac
}

_opensplit_log() {
	_log_lvl="$1"
	shift
	_log_msg="$*"
	_log_cur_num="$(_log_level_num "${OPENSPLIT_LOG_LEVEL:-info}")"
	_log_req_num="$(_log_level_num "$_log_lvl")"

	if [ "$_log_req_num" -gt "$_log_cur_num" ]; then
		return 0
	fi

	# Map to syslog priority
	_log_prio="daemon.info"
	case "$_log_lvl" in
		error) _log_prio="daemon.err" ;;
		warn)  _log_prio="daemon.warn" ;;
		info)  _log_prio="daemon.info" ;;
		debug) _log_prio="daemon.debug" ;;
	esac

	if command -v logger >/dev/null 2>&1 && [ "${OPENSPLIT_NO_SYSLOG:-0}" != "1" ]; then
		logger -t opensplit -p "$_log_prio" -- "$_log_msg" 2>/dev/null || true
	fi

	if [ "${OPENSPLIT_LOG_STDERR:-1}" = "1" ]; then
		printf '[opensplit][%s] %s\n' "$_log_lvl" "$_log_msg" >&2
	fi
}

log_error() {
	_opensplit_log error "$@"
}

log_warn() {
	_opensplit_log warn "$@"
}

log_info() {
	_opensplit_log info "$@"
}

log_debug() {
	_opensplit_log debug "$@"
}

# ------------------------------------------------------------------------------
# Directory & File Helpers
# ------------------------------------------------------------------------------

ensure_dir() {
	_dir="$1"
	if [ -n "$_dir" ] && [ ! -d "$_dir" ]; then
		mkdir -p "$_dir"
	fi
}

now_epoch() {
	date +%s
}

# Atomically write stdin to target file path
atomic_write_stdin() {
	_dest="$1"
	_parent="$(dirname "$_dest")"
	ensure_dir "$_parent"
	_tmp="${_dest}.tmp.$$"
	if cat > "$_tmp"; then
		mv -f "$_tmp" "$_dest"
		return 0
	else
		rm -f "$_tmp" 2>/dev/null || true
		return 1
	fi
}

# Atomically write a string ($2) to target file path ($1)
atomic_write_file() {
	_dest="$1"
	_content="$2"
	printf '%s' "$_content" | atomic_write_stdin "$_dest"
}

# ------------------------------------------------------------------------------
# POSIX Lock Helpers (mkdir-based, BusyBox-safe)
# ------------------------------------------------------------------------------

opensplit_lock() {
	_name="$1"
	_timeout="${2:-15}"
	ensure_dir "$OPENSPLIT_STATE_DIR"
	_lockdir="${OPENSPLIT_STATE_DIR}/${_name}.lock"
	_waited=0

	while ! mkdir "$_lockdir" 2>/dev/null; do
		# Check stale lock if pid file exists
		if [ -f "${_lockdir}/pid" ]; then
			_owner_pid="$(cat "${_lockdir}/pid" 2>/dev/null || true)"
			if [ -n "$_owner_pid" ] && ! kill -0 "$_owner_pid" 2>/dev/null; then
				rm -rf "$_lockdir" 2>/dev/null || true
				continue
			fi
		fi
		if [ "$_waited" -ge "$_timeout" ]; then
			return 1
		fi
		sleep 1
		_waited=$((_waited + 1))
	done

	printf '%s\n' "$$" > "${_lockdir}/pid" 2>/dev/null || true
	return 0
}

opensplit_unlock() {
	_name="$1"
	_lockdir="${OPENSPLIT_STATE_DIR}/${_name}.lock"
	rm -rf "$_lockdir" 2>/dev/null || true
}

# ------------------------------------------------------------------------------
# UCI Helpers (compatible with OpenWrt uci and test mock uci)
# ------------------------------------------------------------------------------

os_uci() {
	uci -c "$OPENSPLIT_UCI_CONF_DIR" "$@"
}

uci_get_option() {
	_pkg="$1"
	_sec="$2"
	_opt="$3"
	_def="${4:-}"
	_val="$(os_uci -q get "${_pkg}.${_sec}.${_opt}" 2>/dev/null || true)"
	if [ -n "$_val" ]; then
		printf '%s\n' "$_val"
	else
		printf '%s\n' "$_def"
	fi
}

uci_get_bool() {
	_pkg="$1"
	_sec="$2"
	_opt="$3"
	_def="${4:-0}"
	_val="$(uci_get_option "$_pkg" "$_sec" "$_opt" "$_def")"
	case "$_val" in
		1|true|TRUE|yes|YES|on|ON)
			echo 1
			;;
		*)
			echo 0
			;;
	esac
}

# Print each item of a UCI list option on its own line.
# Parses `uci show pkg.sec.opt` which formats list values as `'a' 'b' 'c'`.
uci_get_list() {
	_pkg="$1"
	_sec="$2"
	_opt="$3"
	_line="$(os_uci -q show "${_pkg}.${_sec}.${_opt}" 2>/dev/null || true)"
	if [ -z "$_line" ]; then
		return 0
	fi
	_rhs="${_line#*=}"
	# Parse single-quoted tokens emitted by OpenWrt uci show
	printf '%s\n' "$_rhs" | awk '
	{
		s = $0
		if (index(s, "\x27") > 0) {
			while (match(s, /\x27[^\x27]*\x27/)) {
				tok = substr(s, RSTART + 1, RLENGTH - 2)
				if (tok != "") print tok
				s = substr(s, RSTART + RLENGTH)
			}
		} else {
			n = split(s, parts, /[ \t]+/)
			for (i = 1; i <= n; i++) {
				if (parts[i] != "") print parts[i]
			}
		}
	}'
}

# List all section identifiers of a given UCI type in a package, in config order.
uci_list_sections() {
	_pkg="$1"
	_type="$2"
	os_uci -q show "$_pkg" 2>/dev/null | awk -v pkg="$_pkg" -v stype="$_type" '
	{
		prefix = pkg "."
		if (index($0, prefix) != 1) next
		rest = substr($0, length(prefix) + 1)
		eq = index(rest, "=")
		if (eq <= 1) next
		lhs = substr(rest, 1, eq - 1)
		rhs = substr(rest, eq + 1)
		if (index(lhs, ".") == 0 && rhs == stype) {
			print lhs
		}
	}'
}

# Load global log_level from UCI if available
opensplit_load_log_level() {
	_lvl="$(uci_get_option opensplit main log_level "")"
	if [ -n "$_lvl" ]; then
		OPENSPLIT_LOG_LEVEL="$_lvl"
	fi
}

# ------------------------------------------------------------------------------
# Strict Input Validators (Security & Config Hygiene)
# ------------------------------------------------------------------------------

is_valid_uint() {
	case "$1" in
		''|*[!0-9]*) return 1 ;;
		*) return 0 ;;
	esac
}

is_valid_gw_id() {
	_id="$1"
	if [ -z "$_id" ] || [ "${#_id}" -gt 24 ]; then
		return 1
	fi
	case "$_id" in
		[a-z]*) ;;
		*) return 1 ;;
	esac
	case "$_id" in
		*[!a-z0-9_]*) return 1 ;;
		*) return 0 ;;
	esac
}

is_valid_iface() {
	_if="$1"
	if [ -z "$_if" ] || [ "${#_if}" -gt 15 ]; then
		return 1
	fi
	case "$_if" in
		*[!a-zA-Z0-9._@-]*) return 1 ;;
		*) return 0 ;;
	esac
}

is_valid_hex32() {
	_hex="$1"
	case "$_hex" in
		0x[0-9a-fA-F]*|0X[0-9a-fA-F]*)
			_digits="${_hex#??}"
			if [ -z "$_digits" ] || [ "${#_digits}" -gt 8 ]; then
				return 1
			fi
			case "$_digits" in
				*[!0-9a-fA-F]*) return 1 ;;
				*) return 0 ;;
			esac
			;;
		*)
			return 1
			;;
	esac
}

is_valid_mac() {
	_vmac="$1"
	printf '%s\n' "$_vmac" | awk '
		/^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/ { ok = 1 }
		END { exit (ok ? 0 : 1) }
	'
}

normalize_mac() {
	printf '%s\n' "$1" | tr 'A-F' 'a-f'
}

is_valid_ipv4() {
	_ip="$1"
	printf '%s\n' "$_ip" | awk -F. '
	NF != 4 { exit 1 }
	{
		for (i = 1; i <= 4; i++) {
			if ($i !~ /^[0-9]+$/) exit 1
			if (length($i) > 1 && substr($i, 1, 1) == "0") exit 1
			if ($i + 0 < 0 || $i + 0 > 255) exit 1
		}
		exit 0
	}'
}

is_valid_ipv4_cidr() {
	_val="$1"
	case "$_val" in
		*/*)
			_ip="${_val%%/*}"
			_mask="${_val#*/}"
			if [ "${_ip}/${_mask}" != "$_val" ]; then
				return 1
			fi
			is_valid_ipv4 "$_ip" || return 1
			is_valid_uint "$_mask" || return 1
			if [ "$_mask" -lt 0 ] || [ "$_mask" -gt 32 ]; then
				return 1
			fi
			return 0
			;;
		*)
			is_valid_ipv4 "$_val"
			;;
	esac
}

is_valid_ipv6() {
	_ip="$1"
	# Strip optional zone id (%iface) for link-local if someone passes it? No, strict IPv6 addr only.
	printf '%s\n' "$_ip" | awk '
	BEGIN { ok = 0 }
	{
		s = $0
		if (s == "" || s ~ /[^0-9a-fA-F:]/) exit 1
		if (s ~ /:::/) exit 1
		# At most one ::
		c = s
		n_dc = gsub(/::/, "::", c)
		if (n_dc > 1) exit 1
		if (n_dc == 0) {
			n = split(s, g, ":")
			if (n != 8) exit 1
			for (i = 1; i <= n; i++) {
				if (g[i] !~ /^[0-9a-fA-F]{1,4}$/) exit 1
			}
			ok = 1
		} else {
			# Split around ::
			pos = index(s, "::")
			left = substr(s, 1, pos - 1)
			right = substr(s, pos + 2)
			nl = 0; nr = 0
			if (left != "") {
				nl = split(left, gl, ":")
				for (i = 1; i <= nl; i++) {
					if (gl[i] !~ /^[0-9a-fA-F]{1,4}$/) exit 1
				}
			}
			if (right != "") {
				nr = split(right, gr, ":")
				for (i = 1; i <= nr; i++) {
					if (gr[i] !~ /^[0-9a-fA-F]{1,4}$/) exit 1
				}
			}
			if (nl + nr >= 8) exit 1
			ok = 1
		}
	}
	END { exit (ok ? 0 : 1) }
	'
}

is_valid_ipv6_cidr() {
	_val="$1"
	case "$_val" in
		*/*)
			_ip="${_val%%/*}"
			_mask="${_val#*/}"
			if [ "${_ip}/${_mask}" != "$_val" ]; then
				return 1
			fi
			is_valid_ipv6 "$_ip" || return 1
			is_valid_uint "$_mask" || return 1
			if [ "$_mask" -lt 0 ] || [ "$_mask" -gt 128 ]; then
				return 1
			fi
			return 0
			;;
		*)
			is_valid_ipv6 "$_val"
			;;
	esac
}

# Validate 64-bit IPv6 Interface Identifier suffix (e.g. ::1 or ::1234:5678:9abc:def0)
is_valid_ipv6_suffix() {
	_suf="$1"
	case "$_suf" in
		::*)
			# Must be valid IPv6 and contain at most 4 non-empty groups after ::
			is_valid_ipv6 "$_suf" || return 1
			_rest="${_suf#::}"
			if [ -z "$_rest" ]; then
				return 1
			fi
			printf '%s\n' "$_rest" | awk -F: '
				NF >= 1 && NF <= 4 {
					for (i = 1; i <= NF; i++) {
						if ($i !~ /^[0-9a-fA-F]{1,4}$/) exit 1
					}
					exit 0
				}
				{ exit 1 }
			'
			;;
		*)
			return 1
			;;
	esac
}

# Validate port spec: "443", "80,443", "8000-8999", "80,443,8000-8999"
is_valid_port_spec() {
	_spec="$1"
	if [ -z "$_spec" ]; then
		return 1
	fi
	printf '%s\n' "$_spec" | awk -F, '
	{
		for (i = 1; i <= NF; i++) {
			tok = $i
			if (tok ~ /^[0-9]+$/) {
				p = tok + 0
				if (p < 1 || p > 65535) exit 1
			} else if (tok ~ /^[0-9]+-[0-9]+$/) {
				split(tok, r, "-")
				p1 = r[1] + 0; p2 = r[2] + 0
				if (p1 < 1 || p1 > 65535 || p2 < 1 || p2 > 65535 || p1 > p2) exit 1
			} else {
				exit 1
			}
		}
		exit 0
	}'
}

is_valid_domain() {
	_dom="$1"
	if [ -z "$_dom" ] || [ "${#_dom}" -gt 253 ]; then
		return 1
	fi
	printf '%s\n' "$_dom" | awk '
		/^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$/ && !/\.\./ { ok = 1 }
		END { exit (ok ? 0 : 1) }
	'
}

is_valid_timeout() {
	_t="$1"
	printf '%s\n' "$_t" | awk '
		/^[0-9]+[smhd]$/ { ok = 1 }
		END { exit (ok ? 0 : 1) }
	'
}

# Validate absolute directory path for persistent GeoIP/GeoSite storage
is_valid_geo_dir() {
	_gd="$1"
	if [ -z "$_gd" ] || [ "${#_gd}" -gt 255 ]; then
		return 1
	fi
	case "$_gd" in
		/*) ;;
		*) return 1 ;;
	esac
	case "$_gd" in
		*[!a-zA-Z0-9/_.-]*) return 1 ;;
	esac
	case "$_gd" in
		*/..|*/../*) return 1 ;;
	esac
	while [ "$_gd" != "/" ] && [ "${_gd%/}" != "$_gd" ]; do
		_gd="${_gd%/}"
	done
	if [ "$_gd" = "/" ] || [ -z "$_gd" ]; then
		return 1
	fi
	return 0
}

# Resolve OPENSPLIT_GEO_DIR: explicit env override > UCI global.main.geo_dir > /etc/opensplit/geo
opensplit_load_geo_dir() {
	if [ "${_OPENSPLIT_GEO_DIR_FROM_ENV:-0}" = "1" ]; then
		return 0
	fi
	_cfg_geo_dir="$(uci_get_option opensplit main geo_dir "")"
	if [ -n "$_cfg_geo_dir" ]; then
		if is_valid_geo_dir "$_cfg_geo_dir"; then
			while [ "$_cfg_geo_dir" != "/" ] && [ "${_cfg_geo_dir%/}" != "$_cfg_geo_dir" ]; do
				_cfg_geo_dir="${_cfg_geo_dir%/}"
			done
			OPENSPLIT_GEO_DIR="$_cfg_geo_dir"
			return 0
		fi
		log_warn "Ignoring invalid UCI geo_dir '${_cfg_geo_dir}'; falling back to ${OPENSPLIT_DEFAULT_GEO_DIR}"
	fi
	OPENSPLIT_GEO_DIR="$OPENSPLIT_DEFAULT_GEO_DIR"
	return 0
}

is_ipv6_link_local() {
	case "$1" in
		fe8*|fe9*|fea*|feb*|FE8*|FE9*|FEA*|FEB*)
			return 0
			;;
		*)
			return 1
			;;
	esac
}

# Parse and normalize a DNS upstream spec into dnsmasq format: "<ip>[%<dev>]#<port>"
# Accepts:
#   - IPv4: "10.10.10.2", "10.10.10.2#53", "10.10.10.2:1053"
#   - IPv6: "fd00::2", "fd00::2#53", "[fd00::2]:1053", "[fd00::2]#1053",
#           "fe80::1%lan4", "fe80::1%lan4#53", "[fe80::1%lan4]:53"
# Optional $2: fallback egress Linux device for link-local IPv6 without %dev.
normalize_dns_server() {
	_raw="$1"
	_def_dev="${2:-}"
	_raw="$(printf '%s' "$_raw" | tr -d ' \t\r\n')"
	if [ -z "$_raw" ]; then
		return 1
	fi

	_host="$_raw"
	_port="53"
	_dev=""

	case "$_host" in
		\[*\]#*)
			_port="${_host##*\]#}"
			_host="${_host#\[}"
			_host="${_host%%\]#*}"
			;;
		\[*\]:*)
			_port="${_host##*\]:}"
			_host="${_host#\[}"
			_host="${_host%%\]:*}"
			;;
		\[*\])
			_host="${_host#\[}"
			_host="${_host%\]}"
			;;
		*#*)
			_port="${_host##*#}"
			_host="${_host%#*}"
			;;
		*:*)
			# If only a single colon, treat as IPv4:port; multiple colons = bare IPv6
			_rest_colon="${_host#*:}"
			case "$_rest_colon" in
				*:*) ;;
				*)
					_port="$_rest_colon"
					_host="${_host%%:*}"
					;;
			esac
			;;
	esac

	# Validate port
	if ! is_valid_uint "$_port" || [ "$_port" -lt 1 ] || [ "$_port" -gt 65535 ]; then
		return 1
	fi

	# Split optional %<dev> zone identifier
	case "$_host" in
		*%*)
			_dev="${_host#*%}"
			_host="${_host%%\%*}"
			if ! is_valid_iface "$_dev"; then
				return 1
			fi
			;;
	esac

	if is_valid_ipv4 "$_host"; then
		if [ -n "$_dev" ]; then
			return 1
		fi
		printf '%s#%s\n' "$_host" "$_port"
		return 0
	fi

	if is_valid_ipv6 "$_host"; then
		_host="$(printf '%s' "$_host" | tr 'A-F' 'a-f')"
		if [ -z "$_dev" ] && is_ipv6_link_local "$_host" && [ -n "$_def_dev" ] && is_valid_iface "$_def_dev"; then
			_dev="$_def_dev"
		fi
		if is_ipv6_link_local "$_host" && [ -z "$_dev" ]; then
			return 1
		fi
		if [ -n "$_dev" ]; then
			printf '%s%%%s#%s\n' "$_host" "$_dev" "$_port"
		else
			printf '%s#%s\n' "$_host" "$_port"
		fi
		return 0
	fi

	return 1
}

is_valid_dns_server() {
	normalize_dns_server "$1" "${2:-}" >/dev/null 2>&1
}

# Extract bare IP address (without #port or %dev) from a DNS server spec
dns_server_extract_ip() {
	_norm="$(normalize_dns_server "$1" "${2:-}" 2>/dev/null || true)"
	if [ -z "$_norm" ]; then
		return 1
	fi
	_ip="${_norm%#*}"
	_ip="${_ip%%\%*}"
	printf '%s\n' "$_ip"
	return 0
}

# Return "v4" or "v6" for a valid DNS server spec
dns_server_family() {
	_ip="$(dns_server_extract_ip "$1" "${2:-}" 2>/dev/null || true)"
	if [ -z "$_ip" ]; then
		return 1
	fi
	if is_valid_ipv4 "$_ip"; then
		echo "v4"
		return 0
	fi
	if is_valid_ipv6 "$_ip"; then
		echo "v6"
		return 0
	fi
	return 1
}

# ------------------------------------------------------------------------------
# Tag Sanitization (shared between nft.sh and geo.sh, docs/ARCHITECTURE.md §6.1)
# ------------------------------------------------------------------------------

_short_hash8() {
	_in="$1"
	if command -v sha256sum >/dev/null 2>&1; then
		printf '%s' "$_in" | sha256sum | awk '{print substr($1, 1, 8)}'
	elif command -v md5sum >/dev/null 2>&1; then
		printf '%s' "$_in" | md5sum | awk '{print substr($1, 1, 8)}'
	else
		printf '%s' "$_in" | cksum | awk '{printf "%08x\n", $1}' | cut -c1-8
	fi
}

sanitize_tag() {
	_raw="$1"
	case "$_raw" in
		file:*|url:*|http://*|https://*)
			printf 'custom_%s\n' "$(_short_hash8 "$_raw")"
			;;
		*)
			printf '%s\n' "$_raw" | tr 'A-Z' 'a-z' | sed \
				-e 's/!/not_/g' \
				-e 's/[^a-z0-9_]/_/g' \
				-e 's/__*/_/g' \
				-e 's/^_//' \
				-e 's/_$//'
			;;
	esac
}

# ------------------------------------------------------------------------------
# Bitmask & Hex Math (POSIX awk, 32-bit unsigned safe)
# ------------------------------------------------------------------------------

hex_to_dec() {
	_h="$1"
	awk -v h="$_h" 'BEGIN {
		sub(/^0[xX]/, "", h)
		h = tolower(h)
		val = 0
		for (i = 1; i <= length(h); i++) {
			c = substr(h, i, 1)
			d = index("0123456789abcdef", c) - 1
			if (d < 0) exit 1
			val = val * 16 + d
		}
		printf "%.0f\n", val
	}'
}

dec_to_hex32() {
	_d="$1"
	awk -v d="$_d" 'BEGIN {
		n = d + 0
		if (n < 0) n = 0
		hi = int(n / 65536)
		lo = n - hi * 65536
		printf "0x%04x%04x\n", hi, lo
	}'
}

# Compute 32-bit bitwise NOT of a hex mask (e.g. 0x00ff0000 -> 0xff00ffff)
compute_clear_mask() {
	_m="$1"
	_dec="$(hex_to_dec "$_m")"
	awk -v v="$_dec" 'BEGIN {
		inv = 4294967295 - v
		if (inv < 0) inv = 0
		hi = int(inv / 65536)
		lo = inv - hi * 65536
		printf "0x%04x%04x\n", hi, lo
	}'
}

# Check if (val & mask) == val for 32-bit unsigned hex values
hex_within_mask() {
	_val_dec="$(hex_to_dec "$1")"
	_mask_dec="$(hex_to_dec "$2")"
	awk -v a="$_val_dec" -v m="$_mask_dec" 'BEGIN {
		for (b = 0; b < 32; b++) {
			ba = a % 2
			bm = m % 2
			if (ba == 1 && bm == 0) exit 1
			a = int(a / 2)
			m = int(m / 2)
		}
		exit 0
	}'
}

# ------------------------------------------------------------------------------
# JSON Formatting Helpers
# ------------------------------------------------------------------------------

json_escape() {
	printf '%s' "$1" | awk '
	BEGIN { ORS = "" }
	{
		if (NR > 1) printf "\\n"
		s = $0
		gsub(/\\/, "\\\\", s)
		gsub(/"/, "\\\"", s)
		gsub(/\t/, "\\t", s)
		gsub(/\r/, "\\r", s)
		printf "%s", s
	}'
}

json_str() {
	printf '"%s"' "$(json_escape "$1")"
}

json_bool() {
	case "$1" in
		1|true|TRUE|yes) printf 'true' ;;
		*) printf 'false' ;;
	esac
}

# ------------------------------------------------------------------------------
# OpenWrt Interface Resolution
# ------------------------------------------------------------------------------

# Resolve a UCI network interface name (e.g., "lan", "bypass") or raw Linux
# device name (e.g., "br-lan", "lan4") into the underlying Linux device name.
resolve_iface_dev() {
	_in="$1"
	if [ -z "$_in" ]; then
		return 1
	fi

	# If it already exists as a netdev under sysfs, return directly
	if [ -d "${SYS_ROOT}/sys/class/net/${_in}" ]; then
		printf '%s\n' "$_in"
		return 0
	fi

	# Try ubus network.interface.<name> status
	if command -v ubus >/dev/null 2>&1; then
		_ubus_out="$(ubus call "network.interface.${_in}" status 2>/dev/null || true)"
		if [ -n "$_ubus_out" ]; then
			_dev="$(printf '%s\n' "$_ubus_out" | awk -F'"' '
				/"l3_device"[ \t]*:/ { print $4; found=1; exit }
			')"
			if [ -z "$_dev" ]; then
				_dev="$(printf '%s\n' "$_ubus_out" | awk -F'"' '
					/"device"[ \t]*:/ { print $4; found=1; exit }
				')"
			fi
			if [ -n "$_dev" ]; then
				printf '%s\n' "$_dev"
				return 0
			fi
		fi
	fi

	# Fallback to UCI network.<name>.device or ifname
	_uci_dev="$(uci_get_option network "$_in" device "")"
	if [ -z "$_uci_dev" ]; then
		_uci_dev="$(uci_get_option network "$_in" ifname "")"
	fi
	if [ -n "$_uci_dev" ]; then
		printf '%s\n' "$_uci_dev"
		return 0
	fi

	# Final fallback: assume caller passed a Linux netdev directly
	printf '%s\n' "$_in"
	return 0
}

# Initialize OPENSPLIT_GEO_DIR from UCI when not explicitly overridden in environment
opensplit_load_geo_dir
