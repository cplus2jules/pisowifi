#!/bin/sh
set -eu

say() { printf '\n==> %s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
usage() {
	cat <<'EOF'
Usage: ./install.sh --bundle ARCHIVE --trunk IFACE
       [--gpio-chip /dev/gpiochipN] [--gpio-line N]

Run on a dedicated OpenWrt router. ARCHIVE is the signed release archive
beside the extracted folder. IFACE is the Ethernet port carrying tagged VLAN
22 (WAN) and VLAN 13 (customer LAN). Use --allow-unsigned only for local
builds, instead of --bundle.
EOF
}

TRUNK=
GPIO_CHIP=
GPIO_LINE=
BUNDLE=
ALLOW_UNSIGNED=0
while [ "$#" -gt 0 ]; do
	case "$1" in
		--trunk) [ "$#" -ge 2 ] || { usage; exit 2; }; TRUNK=$2; shift 2 ;;
		--gpio-chip) [ "$#" -ge 2 ] || { usage; exit 2; }; GPIO_CHIP=$2; shift 2 ;;
		--gpio-line) [ "$#" -ge 2 ] || { usage; exit 2; }; GPIO_LINE=$2; shift 2 ;;
		--bundle) [ "$#" -ge 2 ] || { usage; exit 2; }; BUNDLE=$2; shift 2 ;;
		--allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) usage >&2; fail "unknown option: $1" ;;
	esac
done

[ "$(id -u)" -eq 0 ] || fail "run as root"
[ -f /etc/openwrt_release ] || fail "this installer is for OpenWrt only"
[ -x ./pisowifi ] || fail "pisowifi binary is missing next to install.sh"
[ -f ./pisowifi.init ] || fail "pisowifi.init is missing next to install.sh"
[ -f ./release-key.pub ] || fail "release-key.pub is missing next to install.sh"
command -v uci >/dev/null 2>&1 || fail "uci is not installed"
command -v nft >/dev/null 2>&1 || fail "nft is not installed (install the OpenWrt nftables package)"
command -v fw4 >/dev/null 2>&1 || fail "firewall4 (fw4) is required"
for service in network firewall dnsmasq; do
	[ -x "/etc/init.d/$service" ] || fail "OpenWrt service /etc/init.d/$service is missing"
done
[ -n "$TRUNK" ] || { usage >&2; fail "--trunk is required; choose the Ethernet interface carrying both VLANs"; }
if [ -z "$GPIO_CHIP" ]; then
	printf 'Coin GPIO character device (for example /dev/gpiochip0): '
	read -r GPIO_CHIP
fi
if [ -z "$GPIO_LINE" ]; then
	printf 'Measured coin GPIO line offset: '
	read -r GPIO_LINE
fi
case "$TRUNK" in [A-Za-z0-9]* ) ;; *) fail "invalid Ethernet interface name: $TRUNK" ;; esac
case "$TRUNK" in *[!A-Za-z0-9_.:-]*) fail "invalid Ethernet interface name: $TRUNK" ;; esac
[ "${#TRUNK}" -le 15 ] || fail "interface names must be at most 15 characters"
case "$GPIO_CHIP" in
	/dev/gpiochip[0-9]*)
		GPIO_CHIP_INDEX=${GPIO_CHIP#/dev/gpiochip}
		case "$GPIO_CHIP_INDEX" in ''|*[!0-9]*) fail "--gpio-chip must be a /dev/gpiochipN path" ;; esac
		;;
	*) fail "--gpio-chip must be a /dev/gpiochipN path" ;;
esac
case "$GPIO_LINE" in ''|*[!0-9]*) fail "--gpio-line must be a 32-bit non-negative integer" ;; esac
awk -v line="$GPIO_LINE" 'BEGIN { if (length(line) > 10 || line + 0 > 4294967295) exit 1 }' \
	|| fail "--gpio-line must be a 32-bit non-negative integer"
[ -c "$GPIO_CHIP" ] || fail "$GPIO_CHIP is not a GPIO character device; enable a compatible GPIO driver/device before installing"
ip link show dev "$TRUNK" >/dev/null 2>&1 || fail "network interface $TRUNK does not exist"

for iface in $(uci -q show network | sed -nE 's/^(network\.[^=]+)=interface$/\1/p'); do
	for option in device ifname; do
		for bound in $(uci -q get "$iface.$option" 2>/dev/null || true); do
			[ "$bound" != "$TRUNK" ] || fail "$TRUNK is already assigned to $iface; detach it before using it as a VLAN trunk"
		done
	done
done
for device in $(uci -q show network | sed -nE "s/^(network\\.[^.]+)\\.type='bridge'$/\\1/p"); do
	for port in $(uci -q get "$device.ports" 2>/dev/null || true); do
		[ "$port" != "$TRUNK" ] || fail "$TRUNK is configured as a port of $device; remove it from the bridge before installing"
	done
done

case "$(uname -m)" in
	armv7l|armv7*) TARGET=armv7-unknown-linux-musleabihf ;;
	x86_64) TARGET=x86_64-unknown-linux-musl ;;
	*) fail "unsupported CPU architecture: $(uname -m)" ;;
esac
if [ "$ALLOW_UNSIGNED" -eq 1 ]; then
	[ -n "$BUNDLE" ] && fail "--bundle and --allow-unsigned cannot be combined"
	printf 'WARNING: installing an unsigned local build by explicit request.\n' >&2
elif [ -z "$BUNDLE" ] || [ ! -f "$BUNDLE" ]; then
	fail "pass the original release archive with --bundle FILE; use --allow-unsigned only for a locally built archive"
else
	./pisowifi release-verify --bundle "$BUNDLE" --public-key ./release-key.pub --kind vendo --target "$TARGET" \
		|| fail "release signature or target verification failed"
fi

if [ -e "/sys/class/net/$TRUNK/master" ]; then
	cat >&2 <<EOF
ERROR: $TRUNK is currently a bridge port. Move it out of the default OpenWrt
LAN bridge before installing; it must be a standalone tagged trunk. Inspect:
  uci show network
  ip -d link show dev $TRUNK
Do not continue until the trunk is no longer enslaved to a bridge.
EOF
	exit 1
fi

if [ -f /etc/pisowifi/config.toml ] && [ -x /etc/init.d/pisowifi ]; then
	say "Upgrading the existing OpenWrt install (configuration and database are kept)"
	./pisowifi --version >/dev/null || fail "this binary cannot run on this device"
	install -m 0755 ./pisowifi /usr/bin/pisowifi.new
	/usr/bin/pisowifi.new --version >/dev/null || { rm -f /usr/bin/pisowifi.new; fail "new binary failed its startup check"; }
	mv /usr/bin/pisowifi.new /usr/bin/pisowifi
	install -m 0755 ./pisowifi.init /etc/init.d/pisowifi
	/etc/init.d/pisowifi enable
	/etc/init.d/pisowifi restart
	say "Upgrade installed: $(/usr/bin/pisowifi --version)"
	exit 0
fi

say "This will configure tagged VLAN 22 as WAN and VLAN 13 as customer LAN on $TRUNK."
say "The selected port must be a standalone trunk; the upstream switch/router must tag both VLANs."
printf 'Continue with this dedicated OpenWrt router? [y/N] '
read -r answer
case "$answer" in y|Y|yes|YES) ;; *) fail "cancelled without changing the configuration" ;; esac

STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/root/pisowifi-openwrt-backup-$STAMP"
mkdir -m 0700 "$BACKUP"
for f in network firewall dhcp; do
	[ -f "/etc/config/$f" ] || fail "missing /etc/config/$f"
	cp -p "/etc/config/$f" "$BACKUP/$f"
done
[ ! -f /etc/pisowifi/config.toml ] || cp -p /etc/pisowifi/config.toml "$BACKUP/config.toml"
printf 'Configuration backup: %s\n' "$BACKUP"

SSH_PORT="$(uci -q get 'dropbear.@dropbear[0].Port' 2>/dev/null || true)"
SSH_PORT="${SSH_PORT:-22}"
case "$SSH_PORT" in ''|*[!0-9]*|0) fail "could not determine a valid Dropbear SSH port" ;; esac

install -d -m 0755 /etc/pisowifi /var/lib/pisowifi
install -m 0644 ./config.example.toml /etc/pisowifi/config.toml
sed -i "s|^ssh_ports = .*|ssh_ports = [$SSH_PORT]|; s|^chip = .*|chip = \"$GPIO_CHIP\"|; s|^line = .*|line = $GPIO_LINE|" /etc/pisowifi/config.toml
chmod 0600 /etc/pisowifi/config.toml
chmod 0700 /var/lib/pisowifi

printf 'Owner dashboard phone MAC address (blank to skip the MAC lock): '
read -r ADMIN_MAC
if [ -n "$ADMIN_MAC" ]; then
	ADMIN_MAC="$(printf '%s' "$ADMIN_MAC" | tr 'A-F' 'a-f')"
	case "$ADMIN_MAC" in
		[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]) ;;
		*) fail "invalid MAC address" ;;
	esac
	sed -i "s|^allow_macs = \\[\\]|allow_macs = [\"$ADMIN_MAC\"]|" /etc/pisowifi/config.toml
else
	printf 'WARNING: dashboard login will be reachable from the customer VLAN; use a strong password.\n' >&2
fi

# Give OpenWrt's netifd two explicit 802.1Q devices and keep its standard
# network/firewall services; pisowifi owns the customer access policy.
uci -q delete network.pisowifi_vlan22
uci set network.pisowifi_vlan22=device
uci set network.pisowifi_vlan22.name='pisowifi_vlan22'
uci set network.pisowifi_vlan22.type='8021q'
uci set network.pisowifi_vlan22.ifname="$TRUNK"
uci set network.pisowifi_vlan22.vid='22'
uci -q delete network.pisowifi_vlan13
uci set network.pisowifi_vlan13=device
uci set network.pisowifi_vlan13.name='pisowifi_vlan13'
uci set network.pisowifi_vlan13.type='8021q'
uci set network.pisowifi_vlan13.ifname="$TRUNK"
uci set network.pisowifi_vlan13.vid='13'

uci -q delete network.pisowifi_wan
uci set network.pisowifi_wan=interface
uci set network.pisowifi_wan.device='pisowifi_vlan22'
uci set network.pisowifi_wan.proto='dhcp'
uci -q delete network.pisowifi_lan
uci set network.pisowifi_lan=interface
uci set network.pisowifi_lan.device='pisowifi_vlan13'
uci set network.pisowifi_lan.proto='static'
uci set network.pisowifi_lan.ipaddr='10.0.0.1'
uci set network.pisowifi_lan.netmask='255.255.224.0'
uci set network.pisowifi_lan.ipv6='0'

uci -q delete dhcp.pisowifi_lan
uci set dhcp.pisowifi_lan=dhcp
uci set dhcp.pisowifi_lan.interface='pisowifi_lan'
uci set dhcp.pisowifi_lan.start='5'
uci set dhcp.pisowifi_lan.limit='7930'
uci set dhcp.pisowifi_lan.leasetime='12h'
uci set dhcp.pisowifi_lan.ignore='0'
uci set dhcp.pisowifi_lan.ra='disabled'
uci set dhcp.pisowifi_lan.dhcpv6='disabled'
uci set dhcp.pisowifi_lan.ndp='disabled'
uci -q delete dhcp.pisowifi_lan.dhcp_option
uci add_list dhcp.pisowifi_lan.dhcp_option='3,10.0.0.1'
uci add_list dhcp.pisowifi_lan.dhcp_option='6,10.0.0.1'
if uci -q get dhcp.lan >/dev/null 2>&1; then
	uci set dhcp.lan.ignore='1'
fi

uci -q delete firewall.pisowifi_lan
uci set firewall.pisowifi_lan=zone
uci set firewall.pisowifi_lan.name='pisowifi_lan'
uci add_list firewall.pisowifi_lan.network='pisowifi_lan'
uci set firewall.pisowifi_lan.input='ACCEPT'
uci set firewall.pisowifi_lan.output='ACCEPT'
uci set firewall.pisowifi_lan.forward='REJECT'
uci -q delete firewall.pisowifi_wan
uci set firewall.pisowifi_wan=zone
uci set firewall.pisowifi_wan.name='pisowifi_wan'
uci add_list firewall.pisowifi_wan.network='pisowifi_wan'
uci set firewall.pisowifi_wan.input='REJECT'
uci set firewall.pisowifi_wan.output='ACCEPT'
uci set firewall.pisowifi_wan.forward='REJECT'
uci set firewall.pisowifi_wan.masq='1'
uci set firewall.pisowifi_wan.mtu_fix='1'
uci -q delete firewall.pisowifi_forwarding
uci set firewall.pisowifi_forwarding=forwarding
uci set firewall.pisowifi_forwarding.src='pisowifi_lan'
uci set firewall.pisowifi_forwarding.dest='pisowifi_wan'
uci -q delete firewall.pisowifi_ssh
uci set firewall.pisowifi_ssh=rule
uci set firewall.pisowifi_ssh.name='pisowifi-ssh-from-private-wan'
uci set firewall.pisowifi_ssh.src='pisowifi_wan'
uci add_list firewall.pisowifi_ssh.src_ip='10.0.0.0/8'
uci add_list firewall.pisowifi_ssh.src_ip='172.16.0.0/12'
uci add_list firewall.pisowifi_ssh.src_ip='192.168.0.0/16'
uci set firewall.pisowifi_ssh.proto='tcp'
uci set firewall.pisowifi_ssh.dest_port="$SSH_PORT"
uci set firewall.pisowifi_ssh.target='ACCEPT'

uci commit network
uci commit dhcp
uci commit firewall

install -m 0755 ./pisowifi /usr/bin/pisowifi
install -m 0755 ./pisowifi.init /etc/init.d/pisowifi

if ! ./pisowifi --config /etc/pisowifi/config.toml print-firewall | nft -c -f -; then
	fail "the kernel rejected the Piso WiFi firewall rules; backup is at $BACKUP"
fi
fw4 check || fail "OpenWrt firewall validation failed; backup is at $BACKUP"

/etc/init.d/network reload
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart
found=0
i=0
while [ "$i" -lt 30 ]; do
	if ip -4 addr show dev pisowifi_vlan13 2>/dev/null | grep -q '10\.0\.0\.1/19'; then
		found=1
		break
	fi
	sleep 1
	i=$((i + 1))
done
[ "$found" -eq 1 ] || fail "VLAN 13 did not receive 10.0.0.1/19; restore from $BACKUP using ./restore.sh"

say "Set the owner dashboard password"
./pisowifi --config /etc/pisowifi/config.toml set-password

/etc/init.d/pisowifi enable
/etc/init.d/pisowifi start
sleep 2
/etc/init.d/pisowifi status || fail "service did not start; inspect logread and restore from $BACKUP if needed"

cat <<EOF

Installed. Backup: $BACKUP
Customer portal: http://10.0.0.1/
Owner dashboard: https://10.0.0.1:8443/
Network: tagged VLAN 22 = DHCP WAN; tagged VLAN 13 = 10.0.0.1/19 customer LAN.

The router has no assumed Wi-Fi radio. Connect an external AP/switch that
bridges the customer SSID to VLAN 13. Verify the coin GPIO path before taking
payments; use /usr/bin/pisowifi coin-probe --chip $GPIO_CHIP.
EOF
