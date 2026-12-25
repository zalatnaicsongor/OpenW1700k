include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-ppe-snapshot
PKG_VERSION:=1
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/airoha-ppe-snapshot
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=Shared, rate-limited Airoha PPE debugfs snapshot
  DEPENDS:=@TARGET_airoha +flock
  PKGARCH:=all
endef

define Build/Compile
	true
endef

define Package/airoha-ppe-snapshot/install
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) ./files/airoha-ppe-snapshot $(1)/usr/libexec/airoha-ppe-snapshot
endef

$(eval $(call BuildPackage,airoha-ppe-snapshot))
