# WireGuard for KOReader

A [KOReader](https://github.com/koreader/koreader) plugin to bring a WireGuard® VPN up and down from the menu.

I am not affiliated with KOReader or with WireGuard. Just a wrapper I made for my own use.

Tested on a **Kobo Clara Colour**. Other Kobo models will probably work, other devices YMMV.

> **Looking for something easier?** If you just want a VPN on your e-reader and don't specifically need WireGuard, the [Tailscale plugin for KOReader](https://github.com/victoria-riley-barnett/koreader-tailscale) ships with an install script and works out of the box, no cross-compiling required.

## Screenshots

| Menu | Config picker | Status |
|---|---|---|
| ![Menu location](screenshots/settings.png) | ![Config picker](screenshots/config-picker.png) | ![Status screen](screenshots/status.png) |

## Will it work on my e-reader?

The plugin needs a kernel feature called TUN. Most Kobo models have it. The Kobo Libra 2 and Clara 2E do not, and there is no way around that short of a custom kernel.

Not sure about yours? Connect over [SSH](#ssh) and run:

```sh
zcat /proc/config.gz | grep CONFIG_TUN
```

`CONFIG_TUN=y` means you are good. `# CONFIG_TUN is not set` means this plugin cannot work on that device.

Per-model data for current Kobo firmware is in [#1](../../issues/1), collected by [@ayaOwO](https://github.com/ayaOwO).

## 1. Build the binaries

WireGuard binaries don't ship on Kobo devices, and at the time of writing there are no pre-built binaries available from reputable sources, so you have to cross-compile them yourself. Kobo kernels are also too old to include the WireGuard kernel module, which is why `wireguard-go` (the userspace implementation) is required alongside `wg`.

Sources:

- `wg` from [wireguard-tools](https://github.com/WireGuard/wireguard-tools)
- `wireguard-go` from [wireguard-go](https://github.com/WireGuard/wireguard-go)

Find your arch first (see [SSH](#ssh) below):

```sh
ssh -p 2222 root@<e-reader> 'uname -m'
```

On a Clara Colour that's `armv7l`, so the targets below are armv7. Adjust if yours differs.

I built mine with Docker. The `wg` build runs a Debian armv7 container under emulation, which is slower but avoids needing a cross-compiler. `wg` is small so it still only took about 30 seconds:

```sh
# wg
docker run --rm --platform linux/arm/v7 -v "$PWD:/out" -w /src debian:bookworm-slim sh -c '
  apt-get update && apt-get install -y --no-install-recommends \
    git make gcc libc6-dev ca-certificates
  git clone https://github.com/WireGuard/wireguard-tools
  cd wireguard-tools/src
  make LDFLAGS=-static
  cp wg /out/
'

# wireguard-go
docker run --rm -v "$PWD:/out" -w /src golang:latest sh -c '
  git clone https://github.com/WireGuard/wireguard-go
  cd wireguard-go
  GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build -o /out/wireguard-go
'
```

## 2. Generate KoboRoot.tgz (Automatic Installation Package)

Instead of copying binaries over SCP and setting permissions manually every time, you can package the plugin and the compiled binaries into a standard Kobo update archive (`KoboRoot.tgz`). When placed in the `.kobo` directory of the e-reader, Kobo's firmware updater extracts it automatically on reboot.

Create the package structure and archive with the following script:

```sh
# Create build staging directory
mkdir -p build/KoboRoot/usr/bin
mkdir -p build/KoboRoot/mnt/onboard/.adds/koreader/plugins/wireguard.koplugin

# Copy binaries into system bin path
cp wg build/KoboRoot/usr/bin/
cp wireguard-go build/KoboRoot/usr/bin/
chmod +x build/KoboRoot/usr/bin/wg build/KoboRoot/usr/bin/wireguard-go

# Copy plugin files (excluding build artifacts / git metadata if needed)
cp -r ./*.lua icons configs build/KoboRoot/mnt/onboard/.adds/koreader/plugins/wireguard.koplugin/

# Build the tarball from inside the staging root
cd build/KoboRoot
tar czf ../KoboRoot.tgz .
cd ../..

echo "Generated: build/KoboRoot.tgz"
```

To install on your Kobo:
1. Connect your Kobo via USB (or use KFMon/NickelMenu).
2. Copy `build/KoboRoot.tgz` to the `.kobo/` folder on your e-reader:
   ```
   /mnt/onboard/.kobo/KoboRoot.tgz
   ```
3. Safely eject and unplug your Kobo. The device will reboot, show the updating screen, and automatically install the binaries to `/usr/bin/` with correct permissions and place the plugin in your KOReader plugins directory.

## 3. Put the binaries on the device (Alternative Manual Method)

If you prefer not to use `KoboRoot.tgz`, you can copy them manually over SCP:

```sh
scp -P 2222 wg wireguard-go root@<e-reader>:/usr/bin/
ssh -p 2222 root@<e-reader> 'chmod +x /usr/bin/wg /usr/bin/wireguard-go'
```

Confirm `/dev/net/tun` exists:

```sh
ssh -p 2222 root@<e-reader> 'ls -l /dev/net/tun'
# if missing:
ssh -p 2222 root@<e-reader> 'mkdir -p /dev/net && mknod /dev/net/tun c 10 200'
```

## 4. Install the plugin

Download the latest `wireguard.koplugin-vX.Y.Z.zip` from the [releases page](../../releases/latest) and unzip it into your KOReader plugins folder, e.g.:

```
/mnt/onboard/.adds/koreader/plugins/wireguard.koplugin/
```

(Or clone this repo into your plugins folder as `wireguard.koplugin/`)

Put your `.conf` files in the `configs/` folder:

```
.../wireguard.koplugin/configs/
```

The filename (without `.conf`) becomes the interface name.

Restart KOReader. Plugin appears under **Network > WireGuard VPN**.

## Use

The plugin lives under Network > WireGuard VPN. Tap the first item to bring the tunnel up or down, picking a config if there's more than one. Tap Status to see which binaries are present, the current `wg show` output and the configs the plugin found.

### Gestures and profiles

Four actions are registered with KOReader's Dispatcher and show up under Gesture Manager > General (or in any profile):

- WireGuard connect
- WireGuard disconnect
- WireGuard toggle
- WireGuard status

## SSH

If you haven't enabled SSH on your e-reader yet, follow this guide: <https://dmpop.github.io/koreader-compendium/16-ssh/>.

## FAQ and troubleshooting

**Why not the normal WireGuard kernel module?**

Kobo kernels are too old to include it, so there is nothing to enable.

**Why wireguard-go?**

It is the userspace implementation, so it runs without the kernel module. It does need `/dev/net/tun`, which step 2 covers.

**Which devices work?**

See [Compatibility](#compatibility).

**Where do the .conf files go?**

In the plugin's own `configs/` folder:

```
/mnt/onboard/.adds/koreader/plugins/wireguard.koplugin/configs/
```

The filename without `.conf` becomes the interface name.

**Does it work with Calibre?**

Yes, that is what I built it for. Bring the tunnel up and KOReader's Calibre plugin can reach the Calibre instance on your home network without it being exposed to the internet.

**Why not Tailscale?**

If you do not specifically need WireGuard, use the Tailscale plugin linked at the top. I already ran a WireGuard server at home, so adding a second overlay network just for the e-reader was not worth it.

**The tunnel does not come up**

Open Status first. It shows which binaries are present, the current `wg show` output and the configs the plugin found, which usually points straight at the cause. After that, check:

- `/dev/net/tun` exists
- `uname -m` on the device matches the arch you built the binaries for
- the config file ends in `.conf` and sits in the folder above

**Kindle: it connects but no traffic goes through**

Kindle firmware firewalls the tunnel. Allow it, where the interface name is the one `ip a` shows for the tunnel:

```sh
iptables -I INPUT 1 -i <interface> -j ACCEPT
```

That lasts until reboot. Put the same line in `/etc/sysconfig/iptables` to keep it. Reported by [@Dasmonk3003](https://github.com/Dasmonk3003) in [#2](../../issues/2).

**Names stop resolving after connecting**

Bringing the tunnel up writes the DNS from your config into `/etc/resolv.conf` and keeps the original at `/tmp/resolv.wg.bak`. Disconnecting puts it back. If a disconnect never ran, because KOReader was killed or the battery went flat, the old DNS is still in that backup:

```sh
cp /tmp/resolv.wg.bak /etc/resolv.conf
```

`/tmp` is cleared on reboot, so do this before restarting the device.

## License

MIT, see [LICENSE](LICENSE).

Made by [Wouter ten Brinke](https://woutertenbrinke.nl), with a [write-up of the project](https://woutertenbrinke.nl/projects/koreader-wireguard) on my site.

## Trademarks

"[WireGuard](https://www.wireguard.com/)" and the "WireGuard" logo are registered trademarks of Jason A. Donenfeld. This project is not affiliated with, endorsed by or sponsored by the WireGuard project, Jason A. Donenfeld, zx2c4 or Edge Security LLC.
