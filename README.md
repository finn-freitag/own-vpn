# Own VPN

Your own VPN on any server, and a small desktop app to switch between all your VPNs.

- **[Server](#server):** a Docker container for your VPS. It uses [WireGuard](https://www.wireguard.com), so every device can connect with the official WireGuard apps.
- **[Desktop app](#desktop-app):** an optional helper for Linux. It lists your own servers next to other VPNs, for example the one of your university, and switches between them with one click.

<img src="docs/screenshot.png" width="440" alt="The desktop app, connected to Frankfurt, with San Francisco, Sydney and a university VPN in the list">

## Server

You need a Linux server with [Docker](https://docs.docker.com/engine/install/) and a public IP address. Repeat these steps on every server.

1. Download the Compose file and enter the public IP address or domain of the server:

   ```sh
   mkdir own-vpn && cd own-vpn
   curl -fsSLO https://raw.githubusercontent.com/finn-freitag/own-vpn/main/server/compose.yml
   echo "VPN_HOST=203.0.113.10" > .env
   ```

2. Start it:

   ```sh
   docker compose up -d
   ```

3. Allow incoming **UDP port 51820** in the firewall of your hosting provider, if it has one. Also allow **TCP port 443** if you want to [connect over HTTPS](#networks-that-block-vpns).

4. Create a configuration for your computer:

   ```sh
   (umask 077 && docker exec vpn vpn add laptop > frankfurt.conf)
   ```

   Copy this file to your computer, for example with `scp`, and delete it from the server. It contains a private key, so treat it like a password. `umask 077` keeps other users of the server from reading it. Create one configuration per device, two devices cannot share one.

### Connect without the desktop app

| Device | How |
| --- | --- |
| Android, iPhone | Install the [WireGuard app](https://www.wireguard.com/install/), run `docker exec vpn vpn qr phone` on the server and scan the code |
| Windows, macOS | Install the [WireGuard app](https://www.wireguard.com/install/) and import the file |
| Linux | `nmcli connection import type wireguard file frankfurt.conf`, or copy it to `/etc/wireguard/` and run `wg-quick up frankfurt` |

### Manage clients

Run these on the server. Changes apply immediately and do not interrupt connected clients.

| Command | |
| --- | --- |
| `docker exec vpn vpn add NAME` | Add a client and print its configuration |
| `docker exec vpn vpn add NAME PUBLIC_KEY` | The same, but the private key never leaves the client. Create a key pair there with `wg genkey` and `wg pubkey`. |
| `docker exec vpn vpn show NAME` | Print the configuration again |
| `docker exec vpn vpn qr NAME` | Show it as QR code |
| `docker exec vpn vpn list` | List clients with last contact and traffic |
| `docker exec vpn vpn remove NAME` | Remove a client |
| `docker exec vpn vpn renew-https` | Change the secret address for [HTTPS](#networks-that-block-vpns), for example after removing a client. All clients need the new one. |

### Settings

Put these in the `.env` file, then run `docker compose up -d`. Settings marked with * are part of the client configurations: after changing them, run `vpn show` and import the configurations again.

| Setting | Default | |
| --- | --- | --- |
| `VPN_HOST` * | | Public IP address or domain of the server, required |
| `VPN_PORT` * | `51820` | UDP port. `443` or `53` can help in networks that block other ports. |
| `VPN_HTTPS_PORT` * | `443` | TCP port for [networks that block VPNs](#networks-that-block-vpns) |
| `VPN_HTTPS_URL` * | | Address of your reverse proxy for it, like `https://example.com` |
| `VPN_CLIENTS` | | Clients to create on startup, like `laptop,phone` |
| `VPN_DNS` * | `9.9.9.9, 149.112.112.112` | DNS servers for the clients ([Quad9](https://quad9.net)) |
| `VPN_ALLOWED_IPS` * | `0.0.0.0/0, ::/0` | What clients send through the VPN, everything by default |
| `VPN_SUBNET` * | `10.71.0.0/24` | Addresses inside the VPN, always a `/24` |
| `VPN_CLIENT_TO_CLIENT` | `false` | `true` lets clients reach each other |
| `VPN_MTU` * | | Packet size, try `1280` if some websites do not load |

Keys and clients are stored in the Docker volume `data`. To update, run `docker compose pull && docker compose up -d`. If you installed the server a while ago, also download `compose.yml` again: newer versions let the part that accepts HTTPS run without any rights.

### Networks that block VPNs

Some hotels, schools and companies only allow websites. For them, the server also accepts connections over HTTPS on TCP port 443. The [desktop app](#desktop-app) uses this by itself if the server does not answer directly, the official WireGuard apps cannot do it. It is slower than a direct connection.

- If the direct way stops working while you are connected, for example in another network, the app changes to HTTPS after about 30 seconds. It also changes back if HTTPS stops working. The app has to run for that, the tray is enough.
- The address is in the configuration, in the line `# Fallback = https://…`. It contains a secret, without it the server looks like an empty website.
- **You installed the server before this existed:** download `compose.yml` again and run `docker compose pull && docker compose up -d`. Then copy the address from `vpn show laptop` into the app: edit the VPN and choose *Connect over HTTPS*.
- **Port 443 is already in use:** Docker reports that when it starts. Set `VPN_HTTPS_PORT=8443` in the `.env` file, although some networks block this port too. If you have a website on this server, its web server can pass on the secret path instead: set `VPN_HTTPS_URL=https://example.com` as well, and forward this path with WebSockets to `https://127.0.0.1:8443`. The certificate there is self-signed, so your web server must not check it.
- **Turn it off:** delete the two marked lines in `compose.yml`.
- **NixOS:** its firewall drops these connections by default. Set `networking.firewall.checkReversePath = "loose"`.
- It gets through networks that only allow HTTPS. It is not made to hide from a state that searches for VPNs.

### Good to know

- **Who can use it:** anyone with a client configuration can use the server's internet connection and reach whatever the container can reach, such as services on the server itself. Only give configurations to people you trust.
- **IPv6:** clients send IPv6 traffic into the VPN too, so it cannot bypass it. Unless you [enable IPv6 in Docker](https://docs.docker.com/engine/daemon/ipv6/) for the network of the container, it ends there and programs use IPv4.
- **The container does not start and mentions `net.ipv6`:** IPv6 is completely disabled on the server. Remove the three `net.ipv6` lines from `compose.yml`.
- **Old kernels:** WireGuard is part of Linux since version 5.6. On older ones, enable the `devices` lines in `compose.yml` to use a slower replacement.

## Desktop app

The app runs on Linux with NetworkManager, which is the default on most desktops, including GNOME and KDE. On other systems, use the WireGuard app.

**Install:** download a package from the [latest release](https://github.com/finn-freitag/own-vpn/releases/latest).

| System | |
| --- | --- |
| Debian, Ubuntu | `sudo apt install ./own-vpn-*.deb` |
| Fedora, openSUSE | the `.rpm` package |
| Other | the `.AppImage`, make it executable and start it |
| NixOS, Nix | `nix run github:finn-freitag/own-vpn` |

**Verify a download (optional):** the release contains `SHA256SUMS`. With the [GitHub CLI](https://cli.github.com), `gh attestation verify FILE --repo finn-freitag/own-vpn` shows whether GitHub built the file from this repository. It also works for plugins, and for the server with `oci://ghcr.io/finn-freitag/own-vpn:latest`.

**Use:**

- **Your servers:** choose *Add VPN* and select the configuration file of each server, or paste it.
- **University or company:** if the VPN is already set up on your computer, it is in the list. Otherwise choose *Add VPN* → *University or company*. This works with Cisco AnyConnect, GlobalProtect, Pulse, Fortinet and others, and needs the OpenConnect plugin of NetworkManager (`network-manager-openconnect-gnome` on Debian and Ubuntu, `NetworkManager-openconnect-gnome` on Fedora, `networkmanager-openconnect` on Arch). OpenVPN files work too, with the OpenVPN plugin.
- **Switch:** click a VPN, in the window or in the tray menu. The app disconnects the current VPN first. If the new one fails, it goes back to the previous one.
- **Only reach the intranet:** edit the university VPN and enable *Only use for the VPN's own network*, so that everything else keeps using your normal connection.

### Home network

A WireGuard VPN that only reaches some addresses, for example your home, runs next to your main VPN. The app recognizes such configurations and shows them under *Networks*.

Routers such as the FRITZ!Box often create configurations for all traffic. Then edit the VPN, choose *Use as: Private network*, and enter its addresses, like `192.168.178.0/24`. If you also enter its domain, like `fritz.box`, your computer finds the devices by name. This needs systemd-resolved, which is the default on Ubuntu and Fedora. On other systems, use the addresses.

### Two VPNs in a row

Edit a WireGuard VPN and choose another one under *Connect through*. The first server then sees your address but not the websites, and the second one sees the websites but not your address. This only helps if different people run the two servers. If the first VPN fails, nothing is sent directly to the second server. The name of the second server is still looked up in your normal network before connecting, unless its configuration contains an IP address.

### Kill switch

By default, your computer uses the normal internet connection if a VPN fails, and for a moment while switching. *Settings* → *Kill switch* changes that:

| | |
| --- | --- |
| **While a VPN is on** | Nothing gets out without the VPN, from connecting until you press *Disconnect*. If the VPN fails, the app shows *Blocked*. |
| **Always** | There is no internet without a VPN. This also applies after a restart as soon as you have logged in, and after logging out again. |

- It works with WireGuard VPNs. *While a VPN is on* has no effect on other VPNs and on plugins such as Tor, *Always* does not allow them.
- *Allow the local network* keeps printers and other devices reachable, see [Local network](#local-network). Turn it off in networks that you do not trust.
- Private networks and Tailscale still work next to it. The connection to your VPN server itself is always allowed.
- Login pages of public Wi-Fi do not open while it blocks. Disconnect or turn it off for a moment.
- If you uninstall the app while it blocks, delete the connection *Kill switch (Own VPN)* in the network settings of your system.

### Local network

A malicious network can tell your computer to send traffic to certain addresses around the VPN (*TunnelVision*). So with WireGuard and Tor, the app only lets private addresses, such as `192.168.x.x`, use the local network directly. Everything else goes through the VPN.

- In networks that give public addresses to their devices, like some universities, you cannot reach these devices while the VPN is on.
- Private addresses remain a risk: a malicious network can pretend to be a device in your company or behind your VPN. The DNS servers of your VPN are protected. With the kill switch, you can turn off the local network completely.
- OpenVPN, OpenConnect and VPNs that you start in the system settings do not have this protection. If the app cannot read the key of a WireGuard VPN, it tells you that this one does not have it either.

### Connect automatically

The app can connect to a VPN by itself when you join a network that you do not trust, such as public Wi-Fi. Choose the VPN under *Settings* → *Connect automatically*, and tick the networks where you do not need it. To add a network there, join it first.

- If you disconnect, it stays off until you join a network again. If the VPN fails, it connects again.
- In a trusted network, only a VPN that was started automatically ends. With the kill switch on *Always*, it stays on.
- The app has to run for this. *Start Own VPN when you log in* starts it in the background.
- For a moment after joining, programs still use the normal connection, and longer if the network is slow or wants you to log in on a website. The kill switch on *Always* prevents that, but then login pages do not open.
- If the network has a login page, the app waits until you have logged in. This needs the connectivity check of NetworkManager. Without it, disconnect to log in, and connect again after that.
- Wi-Fi is recognized by its saved connection, and other networks by the hardware address of the router. Anyone can imitate a Wi-Fi without a password, and someone in your network can imitate the router. Only trust networks where that does not matter.
- VPNs that ask for a password try only once per network.

### Plugins

Plugins add other kinds of connections. Download one from the [latest release](https://github.com/finn-freitag/own-vpn/releases/latest), choose *Plugins* → *Install from file…* and select it. A plugin is a program that can read your files, so only install plugins from people you trust.

- **Tailscale** (`own-vpn-plugin-tailscale-*.tar.gz`): join your tailnet, next to any other VPN, and send all traffic through one of its exit nodes. Needs [Tailscale](https://tailscale.com/download/linux) on your computer, the plugin tells you what else to do. Your own login server, such as Headscale, works too. Exit nodes of the Mullvad add-on are not listed.
- **DNS rules** (`own-vpn-plugin-dns-rules-*.tar.gz`): block domains or allow only some, load blocklists from the internet, and lead domains to other addresses. It works together with every VPN, and still asks the VPN's DNS server. The rules keep working when you close the app, but are off after you log out or restart. Programs with their own DNS, such as browsers with *secure DNS* turned on, ignore them.
- **Tor** (`own-vpn-plugin-tor-*.tar.gz`): send all traffic and DNS queries through the Tor network. Tor itself is included. If it crashes, nothing gets out until it is back or you disconnect. Tor only transports TCP, so calls, some games and ping do not work, and other networks such as Tailscale are disconnected. It is off after you log out or restart. **This hides your address, but it does not make you anonymous:** your browser and your programs can still be recognized. For that, use [Tor Browser](https://www.torproject.org/download/).

To write your own, see [plugins/README.md](plugins/README.md).

### Good to know

The app has no background service and no account. NetworkManager stores and runs the connections, so they also appear in your system settings, stay connected when you close the app, and still work if you uninstall it.

The app runs a WireGuard VPN as a temporary copy, which your system settings show with *(Own VPN)* behind its name. It disappears when you disconnect. If you start the original there, it connects without the features above and without the protection against malicious networks.

## Development

```sh
server/test.sh                 # builds the image and tests it with real clients, needs Docker

cd desktop
npm install
npm start
npm run check && npm test

node --test plugins/test/*.test.mjs   # in the main folder
(cd plugins && go test ./...)
(cd server/https && go test .)
plugins/pack.sh                       # packs the plugins into plugins/release/, needs Go and Nix
```

On NixOS, run `nix develop` first and use `npm install --ignore-scripts`.

`npm run e2e` tests the app with the real NetworkManager and real servers in Docker. It changes the network of your computer, so use a virtual machine. GitHub runs all tests on every change, builds the image for amd64 and arm64 and publishes it to `ghcr.io/finn-freitag/own-vpn`. A tag like `v1.2.3` also creates a release with the desktop packages; set the same version in `desktop/package.json` first.

## License

[MIT](LICENSE)
