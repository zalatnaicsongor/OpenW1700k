include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-ap-bridge
PKG_VERSION:=1
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/airoha-ap-bridge
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Manual provisioning for Airoha native AP bridge fast path
  DEPENDS:=@TARGET_airoha_an7581 +tc-full +kmod-sched-flower +ip-bridge \
    +nftables-json +bpftool-minimal +ucode +ucode-mod-fs +iw +ubus +uci +flock
  PKGARCH:=all
endef

define Package/airoha-ap-bridge/conffiles
/etc/config/airoha_ap_bridge
endef

define Build/Compile
	true
endef

define Package/airoha-ap-bridge/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/libexec/airoha-ap-bridge $(1)/etc/config
	$(INSTALL_BIN) ./files/airoha-ap-bridge $(1)/usr/sbin/
	$(INSTALL_DATA) ./files/inspect.uc $(1)/usr/libexec/airoha-ap-bridge/
	$(INSTALL_CONF) ./files/config $(1)/etc/config/airoha_ap_bridge
endef

$(eval $(call BuildPackage,airoha-ap-bridge))
