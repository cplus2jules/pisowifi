#!/bin/sh
set -eu

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || fail "run as root"
[ "$#" -eq 1 ] || fail "usage: ./restore.sh /root/pisowifi-openwrt-backup-TIMESTAMP"
BACKUP=$1
case "$BACKUP" in /root/pisowifi-openwrt-backup-*) ;; *) fail "backup must be under /root and use the pisowifi-openwrt-backup- prefix" ;; esac
for f in network firewall dhcp; do
	[ -f "$BACKUP/$f" ] || fail "missing $BACKUP/$f"
done

/etc/init.d/pisowifi stop 2>/dev/null || true
/etc/init.d/pisowifi disable 2>/dev/null || true
nft delete table inet pisowifi 2>/dev/null || true
for f in network firewall dhcp; do
	cp -p "$BACKUP/$f" "/etc/config/$f"
done
rm -f /etc/init.d/pisowifi /usr/bin/pisowifi
if [ -f "$BACKUP/config.toml" ]; then
	install -m 0600 "$BACKUP/config.toml" /etc/pisowifi/config.toml
else
	rm -f /etc/pisowifi/config.toml
fi
/etc/init.d/network reload
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart
printf 'OpenWrt configuration restored. /var/lib/pisowifi was left untouched.\n'
