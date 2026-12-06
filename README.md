# VMVVPN

VPN client for Windows 11 x64 in the style of Shadowrocket: a system tunnel on Xray-core (TUN + Wintun), a VLESS subscription, Shadowrocket-syntax rules, a Windows service, and a tray icon. Everything installs from one file, `VMVVPN-Setup.exe`.

Russian translation: [docs/ru.md](docs/ru.md).

For the person setting this up on someone else's computer, two steps are enough: paste the two links (subscription and rules) and press the large button.

## How to use it

1. Double-click `VMVVPN-Setup.exe`. Windows warns that the file is unsigned (see below): choose More info, then Run anyway.
2. Confirm the single UAC prompt. The program installs to `C:\Program Files\VMVVPN` and adds a service and a tray icon.
3. In Settings, paste the subscription link and, if you want, the rules link, then press Save.
4. On the main screen, press the large button. "Protection is on" means the tunnel is up.

After that the VPN starts with Windows. The button pauses the tunnel. It does not remove the service.
Tray colors: gray, yellow, green, red mean off, connecting, on, and error.
Left-click the icon for a small window with the button. Right-click for the menu.

## Build (on a Mac)

```bash
./build.sh            # -> dist/VMVVPN-Setup.exe (+ .sha256)
SKIP_TESTS=1 ./build.sh   # same build without tests
```

Requires `go` >= 1.24, `git`, `jq`, `zip`, `unzip`, and `curl` (Homebrew: `brew install go jq`). `build.sh` downloads Xray-core and Wintun, checks SHA256 against `deps.lock`, draws icons from SVG, builds the exe resources, runs `go vet` and the tests, cross-compiles (`CGO_ENABLED=0 GOOS=windows GOARCH=amd64`), and checks the result. Dependency binaries are not committed.

**Copy to Windows**: a USB drive, cloud storage, or `scp dist/VMVVPN-Setup.exe user@pc:`. Check the hash with `certutil -hashfile VMVVPN-Setup.exe SHA256`.
**Check**: step by step in [docs/WINDOWS_TEST_CHECKLIST.md](docs/WINDOWS_TEST_CHECKLIST.md). The program has not been run on Windows in this tree; the checklist is there for that pass.

## Warnings

- **SmartScreen**: the exe is not code-signed, so Windows shows "Windows protected your PC". That is expected. Choose More info, then Run anyway.
  A code-signing certificate removes the warning. It costs money and is out of scope.
- **Antivirus** software may flag `xray.exe`. That is a known property of Xray. The program does not add Defender exclusions and does not hide anything.
  Confirm the file matches the upstream build with the hashes in `deps.lock` (official XTLS/Xray-core releases).
- Do not use the program where this kind of software is forbidden.

## Licenses: check before publishing a release

| Component | License | Note |
|---|---|---|
| [Xray-core](https://github.com/XTLS/Xray-core) (`xray.exe`, `geoip.dat`, `geosite.dat`) | MPL-2.0 | Distributed as-is. The license text is installed beside the program (`LICENSE-Xray.txt`). If you modify Xray files, you must publish those changes |
| [Wintun](https://www.wintun.net/) (`wintun.dll`, prebuilt 0.14.1) | WireGuard LLC "Prebuilt Binaries License" | **Special terms**: you may distribute it only together with software that uses the DLL through the public API (here, Xray). You may not modify it, resell it alone, or use the WireGuard name in advertising. Read `LICENSE-Wintun.txt` and confirm the terms |
| `golang.org/x/{sys,image,net,text}`, `srwiley/oksvg`, `srwiley/rasterx`, `godbus/dbus` | BSD-3-Clause | |
| `jchv/go-webview2`, `Microsoft/go-winio` | MIT | go-webview2 embeds `WebView2Loader.dll` from the WebView2 SDK (Microsoft's permissive license, see `webviewloader/sdk/LICENSE.txt` in the module) |
| `jchv/go-winloader` | ISC | |
| `fyne.io/systray` | Apache-2.0 | |
| `geoip.dat` / `geosite.dat` | same as the Xray-core release | |

The VMVVPN project license is not chosen yet. Choose it before a public GitHub publication.

## Commands

```
vmvvpn.exe status                 service and tunnel state (asks the service)
vmvvpn.exe rules check <file|URL> what applies from a Shadowrocket config, what is skipped (with line numbers), the routing block
                                  --all every note, --json the whole routing object, --test run real "xray run -test"
vmvvpn.exe check                  check files, settings, and the subscription without changing the system
vmvvpn.exe config [--server N]    print the generated Xray config
vmvvpn.exe install / uninstall    install and remove (usually: double-click Setup, then Settings, Apps)
vmvvpn.exe ui [--show]            tray icon and window; ui --mock: layout in a browser with a stub service
vmvvpn.exe run                    console run without the service (administrator)
```

Preview the layout without Windows: `go run ./cmd/vmvvpn ui --mock`, then open the printed link.
Page parameters: `state=on|off|connecting|retry|error|unconfigured|udpfail`, `theme=dark|light`, `view=settings`.

## Features

- Modes on the main screen: By rules / Everything through the VPN / Everything direct.
- Session speed and traffic, your IP through the VPN, ping to the server, and ping for each server in the list.
- Kill Switch and Windows notifications (link lost, link restored, server changed).
- Route log: which sites went where (kept at most a week, at most 1500 sites), a "where would this site go" check, and one-file diagnostics.

## Checking rules

In the window: Settings, then "Check a site". On the command line:

```
vmvvpn rules test https://example.com/proxy.conf yandex.ru 77.88.55.88 vk.com=87.240.137.164
```

The command shows whether a domain or IP goes through the VPN, goes direct, or is blocked, plus the Xray rule number and the config line.

## Where files live

| What | Where |
|---|---|
| Program, `xray.exe`, `wintun.dll`, `geoip.dat`, `geosite.dat` (bundled) | `C:\Program Files\VMVVPN` (only an administrator can write) |
| Updated `geoip.dat` / `geosite.dat` (downloaded about once a day) | `C:\ProgramData\VMVVPN\geo` |
| Settings (the links), subscription and rules caches, logs | `C:\ProgramData\VMVVPN` (only SYSTEM and administrators) |
| Logs | `...\logs\vmvvpn.log` (service), `xray.log`, `install.log`; rotated; full links are not written |
| Window profile, `ui.json` | `%LOCALAPPDATA%\VMVVPN` (the user's own folder) |
| Tray autostart | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, value `VMVVPN` |

Settings example: `packaging/settings.example.json` (usually everything is set in the window).

## Security

- The window and the tray icon run **without administrator rights** (`asInvoker`). Rights are required only for the installer and the service (LocalSystem).
- Window to service: named pipe `\\.\pipe\VMVVPN` with an ACL (SYSTEM, administrators, interactive users; the network is denied).
  The window page is served on `127.0.0.1` with a one-time token, `Host` and `Origin` checks, and a header against CSRF.
- Secrets (the links) live only in `settings.json` in a folder with restricted access. The log keeps only `https://host/...`.
- Subscription and rules downloads: `http(s)` only, a size limit, timeouts, at most 5 redirects, and a direct path that bypasses the tunnel.
- Defender exclusions are not added. There are no hidden actions.

Reality links follow the current Xray share-link rules. If `sni` is omitted and the host is a domain name, that host is used as `serverName`. An `fm` parameter is copied into `finalmask` and is not created when the link has none. An empty `fp` stays `chrome`. Every loaded profile stays in the server menu. Each row shows the server name, its ping, and a color. Reality with `chrome`, `firefox`, `safari`, or an empty `fp`, and a usable name, is marked green. `ios` and `qq` are marked yellow: those fingerprints are old and have no X25519MLKEM768. `random` and `randomized`, an empty `sni` on an IP host, and plain VLESS (`security` empty or `none`) are marked red. `security=tls` is not marked.

## Layout and documents

| Document | What it covers |
|---|---|
| [docs/ru.md](docs/ru.md) | Russian translation of this README and of the release notes |
| [docs/STATUS.md](docs/STATUS.md) | what is done, what was checked by running it, what was not |
| [docs/SHADOWROCKET_SYNTAX.md](docs/SHADOWROCKET_SYNTAX.md) | supported syntax subset and sources |
| [docs/UI_DESIGN.md](docs/UI_DESIGN.md) | palette, sizes, states, icons, accessibility |
| [docs/DECISIONS.md](docs/DECISIONS.md) | decisions already made |
| [docs/WINDOWS_TEST_CHECKLIST.md](docs/WINDOWS_TEST_CHECKLIST.md) | step-by-step check on Windows |
| [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md) | notes published with a GitHub release |

Packages: `internal/guard` (supervisor: Xray, tunnel check, rotation, updates), `internal/rules` (Shadowrocket to Xray), `internal/xcfg` (Xray config), `internal/sub` (subscriptions), `internal/api` (service control), `internal/ui` (window, tray), `internal/installer`, `internal/payload` (embedded files), `internal/winsvc` (service), `internal/netfetch` (safe downloads).
