# OpenWrt package with the minimal build: DNS, lists, API and command line.
# Copy this directory into package/ of an OpenWrt buildroot or SDK.

include $(TOPDIR)/rules.mk

PKG_NAME:=tipiti
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/tipiti-dev/tipiti.git
PKG_SOURCE_VERSION:=v$(PKG_VERSION)
PKG_MIRROR_HASH:=skip

PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

# Without this, aws-lc gathers extra randomness from CPU timing, which takes most
# of the CPU time at startup. See "Randomness" in docs/decisions.md.
CARGO_PKG_VARS+=AWS_LC_SYS_NO_JITTER_ENTROPY=1

define Package/tipiti
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=IP Addresses and Names
  TITLE:=Network-wide DNS filter (minimal build)
  URL:=https://github.com/tipiti-dev/tipiti
  DEPENDS:=$(RUST_ARCH_DEPENDS)
  USERID:=tipiti=953:tipiti=953
endef

define Package/tipiti/description
  DNS filter with encrypted upstreams, block lists and per-device policies.
  This build leaves out the proxy and the embedded control panel.
endef

define Package/tipiti/conffiles
/etc/tipiti/tipiti.toml
endef

define Build/Compile
	$(call Build/Compile/Cargo,crates/tipitid,--no-default-features)
	$(call Build/Compile/Cargo,crates/tipiti-cli)
endef

define Package/tipiti/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d $(1)/etc/tipiti
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/tipitid $(1)/usr/bin/
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/tipiti $(1)/usr/bin/
	$(INSTALL_BIN) ./files/tipitid.init $(1)/etc/init.d/tipitid
	$(INSTALL_CONF) ./files/tipiti.toml $(1)/etc/tipiti/tipiti.toml
endef

$(eval $(call BuildPackage,tipiti))
