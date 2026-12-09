VPN_FORTINET_VERSION = 1.0
VPN_FORTINET_SITE = $(BR2_EXTERNAL_AINOL_PATH)/package/vpn-fortinet/src
VPN_FORTINET_SITE_METHOD = local
VPN_FORTINET_LICENSE = GPL-3.0+
VPN_FORTINET_DEPENDENCIES = xlib_libX11 cairo
define VPN_FORTINET_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu99 -O2 -Wall -I$(BR2_EXTERNAL_AINOL_PATH)/package/comum -o $(@D)/vpn-fortinet $(@D)/vpn-fortinet.c \
		$$($(PKG_CONFIG_HOST_BINARY) --cflags --libs cairo cairo-xlib x11) -lm $(TARGET_LDFLAGS)
endef
define VPN_FORTINET_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/vpn-fortinet $(TARGET_DIR)/usr/bin/vpn-fortinet
endef
$(eval $(generic-package))
