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

3. Allow incoming **UDP port 51820** in the firewall of your hosting provider, if it has one.

4. Create a configuration for your computer:

   ```sh
   docker exec vpn vpn add laptop > frankfurt.conf
   ```

   Copy this file to your computer, for example with `scp`, and delete it from the server. It contains a private key, so treat it like a password. Create one configuration per device, two devices cannot share one.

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

### Settings

Put these in the `.env` file, then run `docker compose up -d`. Settings marked with * are part of the client configurations: after changing them, run `vpn show` and import the configurations again.

| Setting | Default | |
| --- | --- | --- |
| `VPN_HOST` * | | Public IP address or domain of the server, required |
| `VPN_PORT` * | `51820` | UDP port. `443` or `53` can help in networks that block other ports. |
| `VPN_CLIENTS` | | Clients to create on startup, like `laptop,phone` |
| `VPN_DNS` * | `9.9.9.9, 149.112.112.112` | DNS servers for the clients ([Quad9](https://quad9.net)) |
| `VPN_ALLOWED_IPS` * | `0.0.0.0/0, ::/0` | What clients send through the VPN, everything by default |
| `VPN_SUBNET` * | `10.71.0.0/24` | Addresses inside the VPN, always a `/24` |
| `VPN_CLIENT_TO_CLIENT` | `false` | `true` lets clients reach each other |
| `VPN_MTU` * | | Packet size, try `1280` if some websites do not load |

Keys and clients are stored in the Docker volume `data`. To update, run `docker compose pull && docker compose up -d`.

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

**Use:**

- **Your servers:** choose *Add VPN* and select the configuration file of each server, or paste it.
- **University or company:** if the VPN is already set up on your computer, it is in the list. Otherwise choose *Add VPN* → *University or company*. This works with Cisco AnyConnect, GlobalProtect, Pulse, Fortinet and others, and needs the OpenConnect plugin of NetworkManager (`network-manager-openconnect-gnome` on Debian and Ubuntu, `NetworkManager-openconnect-gnome` on Fedora, `networkmanager-openconnect` on Arch). OpenVPN files work too, with the OpenVPN plugin.
- **Switch:** click a VPN, in the window or in the tray menu. The app disconnects the current VPN first. If the new one fails, it goes back to the previous one.
- **Only reach the intranet:** edit the university VPN and enable *Only use for the VPN's own network*, so that everything else keeps using your normal connection.

### Plugins

Plugins add other kinds of connections. Download one from the [latest release](https://github.com/finn-freitag/own-vpn/releases/latest), choose *Plugins* → *Install from file…* and select it. A plugin is a program that can read your files, so only install plugins from people you trust.

- **Tailscale** (`own-vpn-plugin-tailscale-*.tar.gz`): join your tailnet, next to any other VPN, and send all traffic through one of its exit nodes. Needs [Tailscale](https://tailscale.com/download/linux) on your computer, the plugin tells you what else to do. Your own login server, such as Headscale, works too. Exit nodes of the Mullvad add-on are not listed.
- **DNS rules** (`own-vpn-plugin-dns-rules-*.tar.gz`): block domains or allow only some, load blocklists from the internet, and lead domains to other addresses. It works together with every VPN, and still asks the VPN's DNS server. The rules keep working when you close the app, but are off after you log out or restart. Programs with their own DNS, such as browsers with *secure DNS* turned on, ignore them.
- **Tor** (`own-vpn-plugin-tor-*.tar.gz`): send all traffic and DNS queries through the Tor network. Tor itself is included. If it crashes, nothing gets out until it is back or you disconnect. Tor only transports TCP, so calls, some games and ping do not work, and other networks such as Tailscale are disconnected. It is off after you log out or restart. **This hides your address, but it does not make you anonymous:** your browser and your programs can still be recognized. For that, use [Tor Browser](https://www.torproject.org/download/).

To write your own, see [plugins/README.md](plugins/README.md).

### Good to know

The app has no background service and no account. NetworkManager stores and runs the connections, so they also appear in your system settings, stay connected when you close the app, and still work if you uninstall it.

While switching, your computer uses its normal internet connection for a moment. The app is not a kill switch.

## Development

```sh
server/test.sh                 # builds the image and tests it with real clients, needs Docker

cd desktop
npm install
npm start
npm run check && npm test

node --test plugins/test/*.test.mjs   # in the main folder
(cd plugins && go test ./...)
plugins/pack.sh                       # packs the plugins into plugins/release/, needs Go and Nix
```

On NixOS, run `nix develop` first and use `npm install --ignore-scripts`.

`npm run e2e` tests the app with the real NetworkManager and real servers in Docker. It changes the network of your computer, so use a virtual machine. GitHub runs all tests on every change, builds the image for amd64 and arm64 and publishes it to `ghcr.io/finn-freitag/own-vpn`. A tag like `v1.2.3` also creates a release with the desktop packages; set the same version in `desktop/package.json` first.

## License

[MIT](LICENSE)
