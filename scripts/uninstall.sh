#!/bin/sh
# OpenSplit clean uninstaller for OpenWrt 23.05 / 24.10+ / main
# Pure POSIX sh (BusyBox ash compatible).
# Preserves fw4, flowtable ft, Qualcomm PPE/NSS/ECM drivers, and Wi-Fi NSS!

set -eu

TARGET_HOST=""
INSTALL_ROOT=""
PURGE="0"

usage() {
	cat <<'EOF'
Usage: scripts/uninstall.sh [options]

Options:
  --target <user@host>   Uninstall from a remote OpenWrt router via SSH
  --root <dir>           Uninstall from an alternate root directory (for staging/tests)
  --purge                Also remove /etc/config/opensplit, /etc/opensplit (incl. Geo DB), and legacy Geo cache
  -h, --help             Show this help message
EOF
}

log_info() {
	printf '[opensplit-uninstall] %s\n' "$1"
}

log_err() {
	printf '[opensplit-uninstall] ERROR: %s\n' "$1" >&2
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
		--purge)
			PURGE="1"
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

if [ -n "$TARGET_HOST" ]; then
	log_info "Uninstalling OpenSplit from ${TARGET_HOST} via SSH..."
	remote_flags=""
	if [ "$PURGE" = "1" ]; then
		remote_flags="--purge"
	fi
	ssh "$TARGET_HOST" "sh -s -- ${remote_flags}" < "$0"
	log_info "Remote uninstall from ${TARGET_HOST} completed."
	exit 0
fi

ROOT="${INSTALL_ROOT}"

# Live router cleanup (NEVER touches fw4, flowtable ft, ath11k, nss-wifi, or ecm!)
if [ -z "$INSTALL_ROOT" ]; then
	if [ -x /etc/init.d/opensplit ]; then
		log_info "Stopping and disabling opensplit service..."
		/etc/init.d/opensplit stop >/dev/null 2>&1 || true
		/etc/init.d/opensplit disable >/dev/null 2>&1 || true
	fi

	# Ensure table inet opensplit is removed (NEVER nft flush ruleset!)
	if command -v nft >/dev/null 2>&1; then
		if nft list table inet opensplit >/dev/null 2>&1; then
			nft delete table inet opensplit >/dev/null 2>&1 || true
		fi
	fi

	# Clean up managed single-arm sysctl file (never touches system/ECM sysctl files)
	if [ -f /etc/sysctl.d/90-opensplit.conf ]; then
		rm -f /etc/sysctl.d/90-opensplit.conf
	fi

	# Clean up dnsmasq drop-in files
	dnsmasq_changed="0"
	for conf_path in \
		/tmp/dnsmasq.d/90-opensplit-geosite.conf \
		/tmp/dnsmasq.d/91-opensplit-dns.conf \
		/tmp/dnsmasq.*.d/90-opensplit-geosite.conf \
		/tmp/dnsmasq.*.d/91-opensplit-dns.conf; do
		if [ -f "$conf_path" ]; then
			rm -f "$conf_path"
			dnsmasq_changed="1"
		fi
	done
	if [ "$dnsmasq_changed" = "1" ] && [ -x /etc/init.d/dnsmasq ]; then
		/etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
	fi

	# Remove managed auto-update cron entry
	if [ -f /etc/crontabs/root ] && grep -q '# opensplit-auto-update' /etc/crontabs/root 2>/dev/null; then
		grep -v '# opensplit-auto-update' /etc/crontabs/root > /etc/crontabs/root.opensplit.tmp || true
		mv /etc/crontabs/root.opensplit.tmp /etc/crontabs/root
		if [ -x /etc/init.d/cron ]; then
			/etc/init.d/cron reload >/dev/null 2>&1 || true
		fi
	fi

	rm -rf /var/run/opensplit
fi

log_info "Removing OpenSplit installed files from '${ROOT:-/}'..."

# Core files
rm -f "${ROOT}/etc/init.d/opensplit"
rm -f "${ROOT}/etc/hotplug.d/iface/95-opensplit"
rm -f "${ROOT}/etc/hotplug.d/firewall/95-opensplit"
rm -f "${ROOT}/usr/bin/opensplit"
rm -f "${ROOT}/usr/libexec/rpcd/opensplit"
for lib_file in common.sh nss.sh route.sh nft.sh core.sh geo.sh watchdog.sh; do
	rm -f "${ROOT}/usr/lib/opensplit/${lib_file}"
done
rmdir "${ROOT}/usr/lib/opensplit" 2>/dev/null || true

# LuCI files
rm -f "${ROOT}/usr/share/luci/menu.d/luci-app-opensplit.json"
rm -f "${ROOT}/usr/share/rpcd/acl.d/luci-app-opensplit.json"
for view_file in overview.js general.js gateways.js rules.js devices.js; do
	rm -f "${ROOT}/www/luci-static/resources/view/opensplit/${view_file}"
done
rmdir "${ROOT}/www/luci-static/resources/view/opensplit" 2>/dev/null || true
for asset_file in bridge.js opensplit-ui.js opensplit-ui.css opensplit.css; do
	rm -f "${ROOT}/www/luci-static/resources/opensplit/${asset_file}"
done
rmdir "${ROOT}/www/luci-static/resources/opensplit" 2>/dev/null || true
rm -f "${ROOT}/usr/lib/lua/luci/i18n/opensplit.zh-cn.lmo"

if [ "$PURGE" = "1" ]; then
	log_info "Purging configuration and Geo cache..."
	rm -f "${ROOT}/etc/config/opensplit" "${ROOT}/etc/config/opensplit.new"
	rm -rf "${ROOT}/etc/opensplit" "${ROOT}/var/lib/opensplit"
else
	log_info "Keeping ${ROOT}/etc/config/opensplit (use --purge to remove)."
fi

if [ -z "$INSTALL_ROOT" ]; then
	if [ -x /etc/init.d/rpcd ]; then
		/etc/init.d/rpcd reload >/dev/null 2>&1 || true
	fi
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/ 2>/dev/null || true
fi

log_info "OpenSplit uninstalled cleanly."
