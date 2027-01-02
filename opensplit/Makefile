# SPDX-License-Identifier: GPL-2.0-only
#
# OpenSplit - OpenWrt-native L3 PBR Gateway Split-Routing Package
# Compatible with OpenWrt 23.05 (opkg/IPK), 24.10+, and main (apk/APK).

include $(TOPDIR)/rules.mk

PKG_NAME:=opensplit
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=MIT
PKG_MAINTAINER:=OpenSplit Contributors

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

ifeq ($(ARCH),x86_64)
  RUST_TARGET:=x86_64-unknown-linux-musl
else ifeq ($(ARCH),aarch64)
  RUST_TARGET:=aarch64-unknown-linux-musl
else ifeq ($(ARCH),arm)
  RUST_TARGET:=armv7-unknown-linux-musleabihf
else ifeq ($(ARCH),mipsel)
  RUST_TARGET:=mipsel-unknown-linux-musl
else ifeq ($(ARCH),mips)
  RUST_TARGET:=mips-unknown-linux-musl
else ifeq ($(ARCH),riscv64)
  RUST_TARGET:=riscv64gc-unknown-linux-musl
endif

CARGO_MANIFEST_PATH:=$(if $(wildcard $(CURDIR)/../Cargo.toml),$(CURDIR)/../Cargo.toml,$(CURDIR)/Cargo.toml)

define Package/opensplit
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=OpenWrt L3 PBR Gateway Split-Routing (Dual-Stack, PPE+NSS/ECM Friendly)
  URL:=https://github.com/799953468/luci-app-opensplit
  DEPENDS:=+nftables +ip-full +dnsmasq-full +conntrack +curl +ca-bundle +kmod-nft-core +kmod-nft-fib
endef

define Package/opensplit/description
  OpenSplit is a pure kernel Layer-3 Policy-Based Routing (L3 PBR) gateway
  split-routing engine for OpenWrt 23.05/24.10+/main (fw4/nftables).
  It supports GeoIP (IPv4/IPv6 CIDR), GeoSite (dnsmasq-full nftset), custom
  rules, per-device direct bypass (MAC for IPv6 privacy extensions, IPv4/IPv6,
  and 64-bit IPv6 interface-ID suffix), dual-stack gateway health monitoring
  with hysteresis failover/failback, and full compatibility with both Qualcomm
  upstream PPE+NSS (openwrt-ppe-nss) and classic QCA NSS-ECM hardware offload.
endef

define Package/opensplit/conffiles
/etc/config/opensplit
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
	@if [ -n "$(OPENSPLIT_PREBUILT_BIN)" ] && [ -f "$(OPENSPLIT_PREBUILT_BIN)" ]; then \
		cp "$(OPENSPLIT_PREBUILT_BIN)" "$(PKG_BUILD_DIR)/opensplit"; \
	elif [ -n "$(RUST_TARGET)" ] && [ -f "$(CURDIR)/prebuilt/$(RUST_TARGET)/opensplit" ]; then \
		cp "$(CURDIR)/prebuilt/$(RUST_TARGET)/opensplit" "$(PKG_BUILD_DIR)/opensplit"; \
	elif [ -n "$(RUST_TARGET)" ] && [ -f "$(CARGO_MANIFEST_PATH)" ]; then \
		cargo build --locked --release --target "$(RUST_TARGET)" \
			--manifest-path "$(CARGO_MANIFEST_PATH)" \
			--target-dir "$(PKG_BUILD_DIR)/cargo-target" && \
		cp "$(PKG_BUILD_DIR)/cargo-target/$(RUST_TARGET)/release/opensplit" "$(PKG_BUILD_DIR)/opensplit"; \
	else \
		echo "ERROR: Set OPENSPLIT_PREBUILT_BIN or provide prebuilt/$(RUST_TARGET)/opensplit or Cargo.toml for ARCH=$(ARCH) (RUST_TARGET=$(RUST_TARGET))" >&2; \
		exit 1; \
	fi
	chmod 0755 "$(PKG_BUILD_DIR)/opensplit"
endef

define Package/opensplit/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/opensplit $(1)/etc/config/opensplit

	$(INSTALL_DIR) $(1)/etc/opensplit/geo

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/opensplit $(1)/etc/init.d/opensplit

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/95-opensplit $(1)/etc/hotplug.d/iface/95-opensplit

	$(INSTALL_DIR) $(1)/etc/hotplug.d/firewall
	$(INSTALL_DATA) ./files/etc/hotplug.d/firewall/95-opensplit $(1)/etc/hotplug.d/firewall/95-opensplit

	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/opensplit $(1)/usr/bin/opensplit

	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) ./files/usr/libexec/rpcd/opensplit $(1)/usr/libexec/rpcd/opensplit
endef

define Package/opensplit/postinst
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	if [ -x /etc/init.d/opensplit ]; then
		/etc/init.d/opensplit enable >/dev/null 2>&1 || true
	fi
	if [ -x /etc/init.d/rpcd ]; then
		/etc/init.d/rpcd reload >/dev/null 2>&1 || true
	fi
	echo "OpenSplit installed. Edit /etc/config/opensplit (or use LuCI -> Services -> OpenSplit),"
	echo "then run: opensplit update-geo && /etc/init.d/opensplit start"
fi
exit 0
endef

define Package/opensplit/prerm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	if [ -x /etc/init.d/opensplit ]; then
		/etc/init.d/opensplit stop >/dev/null 2>&1 || true
		/etc/init.d/opensplit disable >/dev/null 2>&1 || true
	fi
fi
exit 0
endef

$(eval $(call BuildPackage,opensplit))
