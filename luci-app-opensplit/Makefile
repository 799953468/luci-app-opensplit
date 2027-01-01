include $(TOPDIR)/rules.mk

LUCI_NAME:=luci-app-opensplit
PKG_NAME:=luci-app-opensplit
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)

LUCI_TITLE:=LuCI support for OpenSplit
LUCI_DESCRIPTION:=Web interface for OpenSplit L3 PBR gateway split-routing with GeoIP/GeoSite, per-device bypass, dual-stack failover, and Qualcomm PPE/NSS diagnostics.
LUCI_DEPENDS:=+opensplit +luci-base +conntrack
LUCI_PKGARCH:=all
LUCI_URL:=https://github.com/799953468/luci-app-opensplit
# Pre-minified by Vite (Tailwind v4 @property/color-mix + ES2022); OpenWrt csstidy/jsmin strips modern CSS & mutates JS
LUCI_MINIFY_CSS:=0
LUCI_MINIFY_JS:=0

PKG_LICENSE:=MIT
PKG_MAINTAINER:=OpenSplit Contributors

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
