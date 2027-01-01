include $(TOPDIR)/rules.mk

ARCH:=arm
BOARD:=airoha
BOARDNAME:=Airoha ARM
SUBTARGETS:=en7523 an7581 an7583 an7589
FEATURES:=dt dt-overlay squashfs nand ramdisk gpio

KERNEL_PATCHVER:=6.18

include $(INCLUDE_DIR)/target.mk
DEFAULT_PACKAGES += \
	kmod-leds-gpio kmod-gpio-button-hotplug

ifdef CONFIG_KERNEL_NET_AIROHA_W1700K_L2
  FILES_DIR += $(PLATFORM_DIR)/files-w1700k
  W1700K_PATCH_DIR := $(PLATFORM_DIR)/patches-w1700k-$(KERNEL_PATCHVER)
  KERNEL_FILE_DEPENDS += $(W1700K_PATCH_DIR)

  define Kernel/Patch
	$(Kernel/Patch/Default)
	$(call PatchDir,$(LINUX_DIR),$(W1700K_PATCH_DIR),w1700k/)
  endef
endif

$(eval $(call BuildTarget))
