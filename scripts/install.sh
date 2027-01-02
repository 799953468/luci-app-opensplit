#!/bin/sh
# OpenSplit direct deployment installer for OpenWrt 23.05 / 24.10+ / main
# Pure POSIX sh (BusyBox ash compatible).

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
REPO_DIR="$(CDPATH='' cd -- "${SCRIPT_DIR}/.." && pwd)"

TARGET_HOST=""
INSTALL_ROOT=""
BIN_PATH=""
WITH_LUCI="auto"
FORCE_CONFIG="0"
SKIP_CHECK="0"

usage() {
	cat <<'EOF'
Usage: scripts/install.sh [options]

Options:
  --target <user@host>   Deploy directly to a remote OpenWrt router via SSH
  --root <dir>           Install into an alternate root directory (for staging/tests)
  --bin <path>           Path to compiled opensplit binary (auto-detected if omitted)
  --with-luci            Install LuCI web interface (luci-app-opensplit)
  --no-luci              Skip LuCI web interface installation
  --force-config         Overwrite existing /etc/config/opensplit (default: preserve)
  --skip-check           Skip running `opensplit check-nss` after installation
  -h, --help             Show this help message

Examples:
  # On the OpenWrt router itself:
  sh scripts/install.sh --bin ./opensplit --with-luci

  # From a PC/Mac via SSH to router 192.168.1.1:
  sh scripts/install.sh --target root@192.168.1.1 --with-luci
EOF
}

log_info() {
	printf '[opensplit-install] %s\n' "$1"
}

log_warn() {
	printf '[opensplit-install] WARN: %s\n' "$1" >&2
}

log_err() {
	printf '[opensplit-install] ERROR: %s\n' "$1" >&2
}

arch_to_triple() {
	case "${1:-}" in
		x86_64|amd64)
			printf 'x86_64-unknown-linux-musl\n'
			;;
		aarch64|arm64)
			printf 'aarch64-unknown-linux-musl\n'
			;;
		armv7l|armv7)
			printf 'armv7-unknown-linux-musleabihf\n'
			;;
		mipsel|mips64el)
			printf 'mipsel-unknown-linux-musl\n'
			;;
		mips)
			printf 'mips-unknown-linux-musl\n'
			;;
		riscv64)
			printf 'riscv64gc-unknown-linux-musl\n'
			;;
		*)
			return 1
			;;
	esac
}

resolve_opensplit_bin() {
	arch="$1"
	allow_host_target="${2:-0}"

	if [ -n "$BIN_PATH" ]; then
		if [ ! -f "$BIN_PATH" ]; then
			log_err "Specified --bin file does not exist: $BIN_PATH"
			return 1
		fi
		printf '%s\n' "$BIN_PATH"
		return 0
	fi

	if [ -n "${OPENSPLIT_BIN:-}" ] && [ -f "${OPENSPLIT_BIN}" ]; then
		printf '%s\n' "${OPENSPLIT_BIN}"
		return 0
	fi

	triple="$(arch_to_triple "$arch" 2>/dev/null || true)"
	if [ -n "$triple" ]; then
		for cand in \
			"${REPO_DIR}/dist/bin/opensplit-${triple}" \
			"${REPO_DIR}/opensplit/prebuilt/${triple}/opensplit" \
			"${REPO_DIR}/target/${triple}/release/opensplit" \
			"${REPO_DIR}/target/${triple}/debug/opensplit"; do
			if [ -f "$cand" ]; then
				printf '%s\n' "$cand"
				return 0
			fi
		done
	fi

	if [ "$allow_host_target" = "1" ]; then
		host_os="$(uname -s 2>/dev/null || true)"
		if [ -n "$INSTALL_ROOT" ] || [ "$host_os" = "Linux" ]; then
			for cand in \
				"${REPO_DIR}/target/release/opensplit" \
				"${REPO_DIR}/target/debug/opensplit"; do
				if [ -f "$cand" ]; then
					printf '%s\n' "$cand"
					return 0
				fi
			done
		fi
		if [ -n "$INSTALL_ROOT" ]; then
			for cand in \
				"${REPO_DIR}/target/release/opensplit.exe" \
				"${REPO_DIR}/target/debug/opensplit.exe"; do
				if [ -f "$cand" ]; then
					printf '%s\n' "$cand"
					return 0
				fi
			done
		fi
	fi

	return 1
}

install_file() {
	src="$1"
	dst="$2"
	mode="$3"
	dst_dir="$(dirname -- "$dst")"

	if [ ! -f "$src" ]; then
		log_err "Missing source file: $src"
		return 1
	fi

	mkdir -p "$dst_dir"
	cp "$src" "$dst"
	chmod "$mode" "$dst"
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--target)
			if [ "$#" -lt 2 ]; then
				log_err "--target requires an argument (e.g. root@192.168.1.1)"
				exit 1
			fi
			TARGET_HOST="$2"
			shift 2
			;;
		--root)
			if [ "$#" -lt 2 ]; then
				log_err "--root requires a directory path"
				exit 1
			fi
			INSTALL_ROOT="$2"
			shift 2
			;;
		--bin)
			if [ "$#" -lt 2 ]; then
				log_err "--bin requires a file path"
				exit 1
			fi
			BIN_PATH="$2"
			shift 2
			;;
		--with-luci)
			WITH_LUCI="1"
			shift
			;;
		--no-luci)
			WITH_LUCI="0"
			shift
			;;
		--force-config)
			FORCE_CONFIG="1"
			shift
			;;
		--skip-check)
			SKIP_CHECK="1"
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			log_err "Unknown option: $1"
			usage
			exit 1
			;;
	esac
done

# Remote SSH deployment mode
if [ -n "$TARGET_HOST" ]; then
	log_info "Probing remote architecture on ${TARGET_HOST}..."
	# shellcheck disable=SC2086
	remote_arch="$(ssh ${SSH_OPTS:-} "$TARGET_HOST" "uname -m" | tr -d '\r\n')"
	if [ -z "$remote_arch" ]; then
		log_err "Failed to detect remote architecture via SSH on ${TARGET_HOST}"
		exit 1
	fi
	remote_triple="$(arch_to_triple "$remote_arch" 2>/dev/null || true)"
	log_info "Remote arch: ${remote_arch} (triple: ${remote_triple:-unknown})"

	if ! local_bin="$(resolve_opensplit_bin "$remote_arch" 0)"; then
		log_err "Could not find opensplit binary for remote arch '${remote_arch}' (${remote_triple:-unknown})."
		log_err "Build with 'cargo build --locked --release --target ${remote_triple:-<triple>}' or pass '--bin <path>'."
		exit 1
	fi
	log_info "Staging binary: ${local_bin}"

	log_info "Deploying OpenSplit to ${TARGET_HOST} via SSH..."
	remote_flags=""
	if [ "$WITH_LUCI" = "1" ]; then
		remote_flags="${remote_flags} --with-luci"
	elif [ "$WITH_LUCI" = "0" ]; then
		remote_flags="${remote_flags} --no-luci"
	fi
	if [ "$FORCE_CONFIG" = "1" ]; then
		remote_flags="${remote_flags} --force-config"
	fi
	if [ "$SKIP_CHECK" = "1" ]; then
		remote_flags="${remote_flags} --skip-check"
	fi

	# Pre-compile Chinese LuCI .lmo translation locally if possible so routers without po2lmo get full i18n
	precompiled_lmo=""
	po_rel="luci-app-opensplit/po/zh_Hans/opensplit.po"
	lmo_rel="luci-app-opensplit/po/zh_Hans/opensplit.zh-cn.lmo"
	lmo_stage="${REPO_DIR}/${lmo_rel}"
	if [ "$WITH_LUCI" != "0" ] && [ -f "${REPO_DIR}/${po_rel}" ]; then
		rm -f "$lmo_stage" 2>/dev/null || true
		if command -v po2lmo >/dev/null 2>&1; then
			(cd "$REPO_DIR" && po2lmo "$po_rel" "$lmo_rel") >/dev/null 2>&1 || true
		fi
		if [ ! -s "$lmo_stage" ] && [ -f "${REPO_DIR}/scripts/po2lmo.py" ]; then
			for py_cmd in python3 python; do
				if command -v "$py_cmd" >/dev/null 2>&1; then
					(cd "$REPO_DIR" && "$py_cmd" scripts/po2lmo.py "$po_rel" "$lmo_rel") >/dev/null 2>&1 || true
					[ -s "$lmo_stage" ] && break
				fi
			done
		fi
		if [ -s "$lmo_stage" ]; then
			precompiled_lmo="$lmo_stage"
		fi
	fi

	stage_tmp="$(mktemp -d "${TMPDIR:-/tmp}/opensplit-ssh-stage.XXXXXX")"
	mkdir -p "${stage_tmp}/opensplit" "${stage_tmp}/dist/bin"
	cp -R "${REPO_DIR}/opensplit/files" "${stage_tmp}/opensplit/files"
	cp -R "${REPO_DIR}/luci-app-opensplit" "${stage_tmp}/luci-app-opensplit"
	cp -R "${REPO_DIR}/scripts" "${stage_tmp}/scripts"
	cp "$local_bin" "${stage_tmp}/dist/bin/opensplit-staged"
	chmod 0755 "${stage_tmp}/dist/bin/opensplit-staged"

	# shellcheck disable=SC2086
	tar -C "$stage_tmp" -cf - opensplit/files luci-app-opensplit scripts dist/bin/opensplit-staged | \
		ssh ${SSH_OPTS:-} "$TARGET_HOST" "
			set -eu
			tmp_dir='/tmp/opensplit-install-$$'
			rm -rf \"\${tmp_dir}\"
			mkdir -p \"\${tmp_dir}\"
			tar -C \"\${tmp_dir}\" -xf -
			sh \"\${tmp_dir}/scripts/install.sh\" --bin \"\${tmp_dir}/dist/bin/opensplit-staged\" ${remote_flags}
			rm -rf \"\${tmp_dir}\"
		"
	rc=$?
	rm -rf "$stage_tmp" 2>/dev/null || true
	if [ -n "$precompiled_lmo" ] && [ -f "$precompiled_lmo" ]; then
		rm -f "$precompiled_lmo" 2>/dev/null || true
	fi
	if [ "$rc" -ne 0 ]; then
		exit "$rc"
	fi
	log_info "Remote deployment to ${TARGET_HOST} completed."
	exit 0
fi

# Determine package manager hint for live router
pkg_hint_cmd() {
	pkg_name="$1"
	if command -v apk >/dev/null 2>&1; then
		printf 'apk add %s' "$pkg_name"
	else
		printf 'opkg update && opkg install %s' "$pkg_name"
	fi
}

check_dependencies() {
	# Only check live system commands when installing to real root
	if [ -n "$INSTALL_ROOT" ]; then
		return 0
	fi

	missing_req=""
	for cmd in nft ip; do
		if ! command -v "$cmd" >/dev/null 2>&1; then
			missing_req="${missing_req} ${cmd}"
		fi
	done

	if [ -n "$missing_req" ]; then
		log_warn "Missing required commands:${missing_req}"
		log_warn "Install core dependencies with: $(pkg_hint_cmd 'nftables ip-full')"
	fi

	if ! command -v conntrack >/dev/null 2>&1; then
		log_info "conntrack CLI not found; attempting to install dependency 'conntrack'..."
		if command -v apk >/dev/null 2>&1; then
			apk add conntrack >/dev/null 2>&1 || true
		elif command -v opkg >/dev/null 2>&1; then
			opkg update >/dev/null 2>&1 || true
			opkg install conntrack >/dev/null 2>&1 || true
		fi
		if command -v conntrack >/dev/null 2>&1; then
			log_info "Installed dependency: conntrack"
		else
			log_warn "conntrack CLI not found (strongly recommended for instant PPE+NSS / NSS-ECM failover cleanup)."
			log_warn "Install with: $(pkg_hint_cmd 'conntrack')"
		fi
	fi

	if ! command -v curl >/dev/null 2>&1 && ! command -v uclient-fetch >/dev/null 2>&1; then
		log_warn "Neither curl nor uclient-fetch found; GeoIP/GeoSite downloads will fail."
		log_warn "Install with: $(pkg_hint_cmd 'curl ca-bundle')"
	fi

	if command -v dnsmasq >/dev/null 2>&1; then
		if ! dnsmasq --version 2>/dev/null | grep -q 'nftset'; then
			log_warn "Installed dnsmasq lacks nftset support; GeoSite/domain rules require dnsmasq-full."
			log_warn "Replace stock dnsmasq with dnsmasq-full (e.g. $(pkg_hint_cmd 'dnsmasq-full'))."
		fi
	else
		log_warn "dnsmasq not found; GeoSite/domain rules require dnsmasq-full."
	fi
}

local_arch="$(uname -m 2>/dev/null || printf 'x86_64')"
if ! RESOLVED_BIN="$(resolve_opensplit_bin "$local_arch" 1)"; then
	local_triple="$(arch_to_triple "$local_arch" 2>/dev/null || printf '<triple>')"
	log_err "Could not locate compiled opensplit binary for arch '${local_arch}'."
	log_err "Pass '--bin <path>', set OPENSPLIT_BIN, or build with 'cargo build --locked --release --target ${local_triple}'."
	exit 1
fi

check_dependencies

ROOT="${INSTALL_ROOT}"
log_info "Installing OpenSplit core files into '${ROOT:-/}' (binary: ${RESOLVED_BIN})..."

# Config file (preserve existing unless --force-config)
mkdir -p "${ROOT}/etc/config" "${ROOT}/etc/opensplit/geo"
if [ -f "${ROOT}/etc/config/opensplit" ] && [ "$FORCE_CONFIG" != "1" ]; then
	log_info "Preserving existing ${ROOT}/etc/config/opensplit (saving template as opensplit.new)"
	install_file "${REPO_DIR}/opensplit/files/etc/config/opensplit" "${ROOT}/etc/config/opensplit.new" 0644
else
	install_file "${REPO_DIR}/opensplit/files/etc/config/opensplit" "${ROOT}/etc/config/opensplit" 0644
fi

# Init script & hotplug hooks
install_file "${REPO_DIR}/opensplit/files/etc/init.d/opensplit" "${ROOT}/etc/init.d/opensplit" 0755
install_file "${REPO_DIR}/opensplit/files/etc/hotplug.d/iface/95-opensplit" "${ROOT}/etc/hotplug.d/iface/95-opensplit" 0644
install_file "${REPO_DIR}/opensplit/files/etc/hotplug.d/firewall/95-opensplit" "${ROOT}/etc/hotplug.d/firewall/95-opensplit" 0644

# Compiled Rust CLI/daemon binary
install_file "${RESOLVED_BIN}" "${ROOT}/usr/bin/opensplit" 0755

# Clean up legacy shell libraries from pre-Rust installs
for legacy_lib in common.sh nss.sh route.sh nft.sh core.sh geo.sh watchdog.sh; do
	rm -f "${ROOT}/usr/lib/opensplit/${legacy_lib}"
done
rmdir "${ROOT}/usr/lib/opensplit" 2>/dev/null || true

# rpcd ubus backend shim
install_file "${REPO_DIR}/opensplit/files/usr/libexec/rpcd/opensplit" "${ROOT}/usr/libexec/rpcd/opensplit" 0755

# Decide whether to install LuCI views
do_luci="0"
if [ "$WITH_LUCI" = "1" ]; then
	do_luci="1"
elif [ "$WITH_LUCI" = "auto" ]; then
	if [ -d "${ROOT}/www/luci-static/resources/view" ] || [ -d "${ROOT}/usr/share/luci/menu.d" ]; then
		do_luci="1"
	fi
fi

if [ "$do_luci" = "1" ]; then
	log_info "Installing LuCI web interface (luci-app-opensplit)..."
	install_file "${REPO_DIR}/luci-app-opensplit/root/usr/share/luci/menu.d/luci-app-opensplit.json" \
		"${ROOT}/usr/share/luci/menu.d/luci-app-opensplit.json" 0644
	install_file "${REPO_DIR}/luci-app-opensplit/root/usr/share/rpcd/acl.d/luci-app-opensplit.json" \
		"${ROOT}/usr/share/rpcd/acl.d/luci-app-opensplit.json" 0644

	install_file "${REPO_DIR}/luci-app-opensplit/htdocs/luci-static/resources/view/opensplit/overview.js" \
		"${ROOT}/www/luci-static/resources/view/opensplit/overview.js" 0644
	# Clean up legacy per-tab view wrappers removed after switching to single-view SPA menu
	for legacy_view in general.js gateways.js rules.js devices.js; do
		rm -f "${ROOT}/www/luci-static/resources/view/opensplit/${legacy_view}"
	done
	for asset_file in bridge.js opensplit-ui.js opensplit-ui.css; do
		if [ -f "${REPO_DIR}/luci-app-opensplit/htdocs/luci-static/resources/opensplit/${asset_file}" ]; then
			install_file "${REPO_DIR}/luci-app-opensplit/htdocs/luci-static/resources/opensplit/${asset_file}" \
				"${ROOT}/www/luci-static/resources/opensplit/${asset_file}" 0644
		fi
	done
	# Clean up legacy stylesheet from pre-React installs
	rm -f "${ROOT}/www/luci-static/resources/opensplit/opensplit.css"

	lmo_prebuilt="${REPO_DIR}/luci-app-opensplit/po/zh_Hans/opensplit.zh-cn.lmo"
	po_file="${REPO_DIR}/luci-app-opensplit/po/zh_Hans/opensplit.po"
	lmo_dst="${ROOT}/usr/lib/lua/luci/i18n/opensplit.zh-cn.lmo"
	if [ -s "$lmo_prebuilt" ]; then
		install_file "$lmo_prebuilt" "$lmo_dst" 0644
	elif [ -f "$po_file" ]; then
		mkdir -p "${ROOT}/usr/lib/lua/luci/i18n"
		if command -v po2lmo >/dev/null 2>&1; then
			po2lmo "$po_file" "$lmo_dst" >/dev/null 2>&1 || true
		fi
		if [ ! -s "$lmo_dst" ] && [ -f "${REPO_DIR}/scripts/po2lmo.py" ]; then
			for py_cmd in python3 python; do
				if command -v "$py_cmd" >/dev/null 2>&1; then
					"$py_cmd" "${REPO_DIR}/scripts/po2lmo.py" "$po_file" "$lmo_dst" >/dev/null 2>&1 || true
					[ -s "$lmo_dst" ] && break
				fi
			done
		fi
	fi
else
	log_info "Skipping LuCI installation (use --with-luci to force)."
fi

# Live router post-install actions
if [ -z "$INSTALL_ROOT" ]; then
	if [ -x /etc/init.d/opensplit ]; then
		/etc/init.d/opensplit enable >/dev/null 2>&1 || true
	fi
	if [ -x /etc/init.d/rpcd ]; then
		/etc/init.d/rpcd reload >/dev/null 2>&1 || true
	fi
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/ 2>/dev/null || true

	if [ "$SKIP_CHECK" != "1" ] && [ -x /usr/bin/opensplit ]; then
		log_info "Running Qualcomm PPE+NSS / NSS-ECM compatibility check..."
		/usr/bin/opensplit check-nss || true
	fi
fi

log_info "Installation complete!"
log_info "Next steps:"
log_info "  1. Edit /etc/config/opensplit (or open LuCI -> Services -> OpenSplit)"
log_info "  2. Run: opensplit update-geo"
log_info "  3. Enable & start: /etc/init.d/opensplit enable && /etc/init.d/opensplit start"
