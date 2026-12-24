# Plugins

A plugin adds connections to the desktop app. It contains everything that is specific to it, the app only provides lists, forms and the switching.

- `tailscale/`: joins a tailnet and uses its exit nodes
- `dns-rules/`: blocks or redirects domains. Its helper in `src/` is a Go program that answers the DNS queries of the computer.
- `tor/`: sends all traffic through Tor. Its helper in `src/` runs Tor and passes on what arrives at a virtual network device. `build.nix` builds Tor as one static file that runs on every distribution.
- `tun/`: the code for virtual network devices that both helpers share
- `pack.sh`: packs every plugin into `release/`, ready to be installed in the app. Needs Go for the helpers and [Nix](https://nixos.org/download/) for Tor. The version of Tor comes from `flake.lock`: run `nix flake update` and publish a new release when Tor has a security update.
- `test/`: run it with `node --test plugins/test/*.test.mjs`. The helpers have their own tests: `cd plugins && go test ./...`

## Structure

A plugin is a `.tar.gz` file with one folder. The app unpacks it to `~/.local/share/own-vpn/plugins/ID/`. The folder needs a `plugin.json`:

```json
{
	"api": 1,
	"id": "example",
	"name": "Example",
	"version": "1.0.0",
	"description": "One sentence for the user.",
	"run": "plugin.mjs"
}
```

`run` is the program of the plugin. Files ending in `.js`, `.mjs` or `.cjs` run in the Node.js of the app, everything else has to be executable. The app starts it when it needs it, and ends it by closing its standard input. Connections should stay as they are then.

The plugin may store data in the folder `OWN_VPN_DATA` (environment variable). It survives updates. Do not store anything in the plugin's own folder.

## Messages

The app writes one JSON message per line to the standard input, the plugin answers on the standard output. The answer has the same `id`, and either a `result` or an `error` with a sentence for the user. Several requests can run at the same time. Everything on the error output ends up in the log of the app.

```
→ {"id":1,"method":"connect","params":{"id":"berlin"}}
← {"id":1,"error":"The server does not answer."}
```

| Method | Params | Result |
| --- | --- | --- |
| `list` | `dns` | `connections`, or a `problem` that the user has to solve first, optionally with a `command` to copy. Has to answer quickly, the app calls it often. |
| `connect` | `id` | Answer when connected. May take as long as the user needs, for example to log in. |
| `disconnect` | `id` | Answer when disconnected. If the connection is still being established, cancel that, and answer the `connect` with an error. |
| `settings` | | List of fields, empty if there are no settings |
| `save` | `values` | Values by the name of the field. An error keeps the form open. |

**Connections** have these properties:

| | |
| --- | --- |
| `id` | Any text, unique within the plugin |
| `name` | Shown in the list |
| `role` | `tunnel` if it carries all traffic: the app keeps only one tunnel active and goes back to the previous one if connecting fails. `network` if it only adds a network: it runs next to everything else. `filter` if it changes the traffic of all others, for example their DNS. |
| `state` | `off`, `connecting`, `on` or `disconnecting` |
| `kind`, `server` | Optional, shown below the name. Without `kind`, the name of the plugin is used. |
| `exclusive` | Optional, `true` if a tunnel does not allow networks next to it, because they would reveal who the user is. The app disconnects them. |
| `dns` | Optional, only if the system does not know the DNS servers of the connection: `{"domains":["corp.example"],"servers":["10.0.0.1"]}`. While the connection is on, the app passes this to `list` of all other plugins, as a list in `dns`. |

**Fields** have a `name`, a `label`, a `value`, an optional `hint`, and a `type`: `text` or `textarea` (optional `placeholder`), `checkbox`, or `select` (`options` with `value` and `label`).

The plugin can send **events** at any time:

| | |
| --- | --- |
| `{"event":"change"}` | Something in `list` has changed, the app asks for it again |
| `{"event":"open","url":"https://…"}` | Opens a page in the browser, for example to log in |

## Hints

- Plugins run with the rights of the user. If something needs root once, report a `problem` with the `command`.
- Programs that keep running after the app is closed can be started with `systemd-run --user`. Use absolute paths there.
- Without root, a program can open a tun device that NetworkManager has created for the user (`nmcli connection add type tun tun.owner UID …`).
