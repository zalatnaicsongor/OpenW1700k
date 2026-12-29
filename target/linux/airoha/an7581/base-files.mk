PKG_PREPARED_DEPENDS += CONFIG_KERNEL_NET_AIROHA_W1700K_L2

ifdef CONFIG_KERNEL_NET_AIROHA_W1700K_L2
  define Package/base-files/install-target
	$(RM) $(1)/etc/hotplug.d/iface/51-bridge-hw-offload \
		$(1)/etc/hotplug.d/net/50-bridge-hw-offload
  endef
endif
