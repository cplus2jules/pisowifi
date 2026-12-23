# Piso WiFi on OpenWrt

This deployment runs the Piso WiFi service on OpenWrt, using a single
standalone Ethernet trunk with **tagged VLAN 22 for the upstream/WAN** and
**tagged VLAN 13 for the customer LAN**. It supports the Orange Pi One
(Allwinner H3) and x86-64 mini PCs. It is a dedicated-router configuration:
the Piso WiFi firewall deliberately drops forwarding that does not come from
the configured paid customer devices.

## Hardware and network requirements

- **Orange Pi One:** use an OpenWrt image for the `sunxi/cortexa7` target and
  the `xunlong_orangepi-one` device profile from the official
  [firmware selector](https://firmware-selector.openwrt.org/). The board has
  one Ethernet port and no built-in Wi-Fi.
- **x86-64 mini PC:** use the official generic x86/64 image appropriate for
  the machine's BIOS/UEFI boot mode. Select the trunk interface explicitly;
  interface names and port counts differ between mini PCs.
- **One physical Ethernet interface** must carry both VLANs as tagged frames.
  VLAN 22 must reach a DHCP-speaking upstream network. VLAN 13 must reach the
  customer access network. The VLAN 22 subnet must not overlap the customer
  subnet `10.0.0.0/19`. The selected interface must not be a member of an
  OpenWrt bridge or used by another OpenWrt interface.
- Provide an external access point or switch that places the customer SSID
  on VLAN 13. Piso WiFi does not assume or configure an on-board or USB Wi-Fi
  radio. Keep client isolation enabled on the AP.
- **Coin GPIO is hardware-specific.** The Orange Pi can use its GPIO header if
  the installed OpenWrt kernel exposes the GPIO character device. An x86
  mini PC needs a compatible GPIO device and a measured line offset; do not
  assume its header, USB adapter or GPIO numbering. The installer requires a
  live `/dev/gpiochipN` character device and a measured line offset; resolve
  that hardware requirement before installing.
- Use a dedicated fresh OpenWrt installation. The setup adds VLAN devices,
  DHCP, firewall zones and a forwarding rule; it does not convert an existing
  general-purpose router configuration into a safe multi-purpose router.
  Keep local console access available during the first network reload.

If the selected physical interface is part of `br-lan`, remove only that
port from the bridge in LuCI or UCI, then reload the network and confirm it
has no `master` in `ip -d link show dev IFACE`. For example, inspect
`uci show network` and, if the identified bridge device lists only `eth0`,
remove that exact port using its actual section name:

```sh
uci del_list network.@device[0].ports='eth0'
uci commit network
/etc/init.d/network reload
```

Do not copy the example section index blindly: it varies by image. The
installer refuses to proceed while the selected interface is still enslaved
to a bridge.

## Install

1. Flash and boot the matching official OpenWrt image. Keep console access
   and set an administrator password.
2. Connect the trunk to the selected Ethernet port. Confirm the parent
   interface name with `ip -br link`; confirm that VLANs 22 and 13 are tagged
   on the upstream switch/router. VLAN 22 must obtain an upstream DHCP lease.
3. Download the matching `pisowifi-openwrt-armv7.tar.gz` (Orange Pi One) or
   `pisowifi-openwrt-x86_64.tar.gz` (x86-64) asset from a Piso WiFi GitHub
   Release. Keep the original archive beside the extracted folder; the
   installer verifies its signature and architecture before changing
   anything. Extract the archive and enter its folder.
4. Measure the coin input offset before installing:

   ```sh
   ./pisowifi coin-probe --chip /dev/gpiochip0 --seconds 15
   ```

   Drop a coin during the probe and use its reported line offset below.
5. Run the installer as root, replacing `eth0` and line `12` below with the
   interface and measured line offset for your setup:

   ```sh
   ./install.sh --bundle ../pisowifi-openwrt-armv7.tar.gz \
     --trunk eth0 --gpio-chip /dev/gpiochip0 --gpio-line 12
   ```

   For an x86-64 system, substitute the x86-64 archive and folder. The script
   asks whether to continue and asks for the owner phone's Wi-Fi MAC. Enter
   the MAC to lock the dashboard to that device; a blank answer skips the
   lock, so the dashboard login is reachable to customer devices and must
   have a strong password. It also asks you to set the dashboard password.
   The config template assumes an active-low coin output; edit
   `/etc/pisowifi/config.toml` and restart the service if your acceptor uses
   different polarity.
6. After the network reload, connect an AP/client network on VLAN 13. The
   portal is `http://10.0.0.1/`; the owner dashboard is
   `https://10.0.0.1:8443/`. Verify the certificate fingerprint on first
   use. From the router console, inspect `logread -e pisowifi` and run
   `/usr/bin/pisowifi coin-probe --chip /dev/gpiochipN` to confirm coin
   pulses before accepting payments.

The installer saves the original OpenWrt `network`, `firewall` and `dhcp`
files in `/root/pisowifi-openwrt-backup-*`. To restore them, run
`./restore.sh /root/pisowifi-openwrt-backup-TIMESTAMP` from the extracted
bundle. It leaves `/var/lib/pisowifi` untouched; copy that directory
separately if you want to remove the database.

## Build and update

On a build host with Rust targets `armv7-unknown-linux-musleabihf` and
`x86_64-unknown-linux-musl`, Zig and `cargo-zigbuild` installed, run
`scripts/build-pi.sh`. It produces unsigned OpenWrt archives in `dist/` in
addition to the existing Armbian and hub bundles. Local test installs must
explicitly use `--allow-unsigned` instead of `--bundle`; never use that option
for a downloaded release.

OpenWrt assets are manually installed and are not in the service's automatic
update channel. To upgrade, download and extract the matching signed archive,
then run its `install.sh --bundle ../ARCHIVE.tar.gz --trunk IFACE`. The
installer preserves `/etc/pisowifi/config.toml` and the database and restarts
the procd service. Keep the release's original archive next to the extracted
folder for signature verification. Dashboard OTA installation relies on
systemd and is not supported on OpenWrt.

The OpenWrt init service runs as root under procd so it can program nftables,
bind the portal port and access GPIO. OpenWrt's firewall4 remains enabled;
its dedicated Piso WiFi zones permit the application firewall to enforce
paid-only forwarding. Do not remove the Piso WiFi forwarding rule or stop
firewall4.
