include $(TOPDIR)/rules.mk

PKG_NAME:=w1700k-l2-focused-profile
PKG_VERSION:=1
PKG_RELEASE:=1
PKG_LICENSE:=ISC
PKGARCH:=all

include $(INCLUDE_DIR)/package.mk

define Package/w1700k-l2-focused-profile
  SECTION:=net
  CATEGORY:=Base system
  TITLE:=W1700K explicit L2-focused measurement profile
  DEPENDS:=+firewall4 @TARGET_airoha_an7581_DEVICE_gemtek_w1700k-ubi
  CONFLICTS:=bridger luci-app-airoha-flowsense kmod-ipt-offload
endef

define Package/w1700k-l2-focused-profile/description
 Install a profile marker that suppresses firewall4 generated inet and bridge IP
 flowtables, even with preserved offload UCI settings, and skips only the Airoha
 classifier-specific firewall reload helpers. Ordinary nftables filtering, NAT,
 software routing, bridge policy and kernel capabilities remain. This is not a
 native L2 publisher or hardware offload enable switch.
endef

define Build/Compile
endef

define Package/w1700k-l2-focused-profile/install
	$(INSTALL_DIR) $(1)/usr/share/w1700k $(1)/etc/uci-defaults
	$(INSTALL_DATA) ./files/l2-focused.profile $(1)/usr/share/w1700k/l2-focused.profile
	$(INSTALL_BIN) ./files/99-w1700k-l2-focused $(1)/etc/uci-defaults/99-w1700k-l2-focused
endef

$(eval $(call BuildPackage,w1700k-l2-focused-profile))
