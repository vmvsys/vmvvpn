# VMVVPN

VMVVPN is a VPN client for Windows 11 x64. One installer, `VMVVPN-Setup.exe`, installs a Windows service, a tray process, and a window. The tunnel uses Xray-core with TUN and Wintun. Servers come from a VLESS subscription. A subscription can also contain a plain WireGuard profile (`wireguard://`) or an AmneziaWG `vpn://` conf whose header fields are the ordinary WireGuard message types. An ordinary profile is brought up with the Windows WireGuard driver (`WireGuardCreateAdapter`, `WireGuardSetConfiguration`, `WireGuardSetAdapterState` in `wireguard.dll`). A profile with AmneziaWG junk, a non-default `H1`-`H4`, or the other AmneziaWG fields is brought up with the AmneziaWG Windows tunnel: Wintun, then `IpcSet`, then `Up`, then the official address, route, and handshake-socket binding. An xray `fm` finalmask (`salamander`, `mkcp-legacy`, `xdns`, `xicmp`, `noise`, `header-custom`, `realm`, `udphop`, `sudoku`, `fragment`, `xmc`) is kept in the list and is not opened. Neither driver applies those masks. Routing uses a subset of Shadowrocket rule syntax.

Author: VMV Systems. Site: https://vmvsys.net. Email: max@vmvsys.net.

Russian translation: [docs/ru.md](docs/ru.md).

## Requirements

- Go 1.26.0, as declared in `go.mod`
- `git`, `jq`, `zip`, `unzip`, `curl`, and `shasum`
- Windows 11 x64 to run the installer
- A VLESS subscription URL, entered in Settings at runtime. This repository does not contain one.

## Build

From the repository root:

```bash
./build.sh
SKIP_TESTS=1 ./build.sh
```

`build.sh` downloads Xray-core and Wintun, checks SHA256 against `deps.lock`, builds icons and the Windows version resource, runs `go vet` and the tests, and cross-compiles with `CGO_ENABLED=0 GOOS=windows GOARCH=amd64`. Dependency binaries are not committed.

The version stamp is `DDMMYYHHmm` in Europe/Moscow unless `VERSION` is set. `2011261822` is 20 November 2026, 18:22.

Output, both gitignored:

- `dist/VMVVPN-Setup.exe`
- `dist/VMVVPN-Setup.exe.sha256`

## Release contents

`scripts/release.sh` publishes a GitHub release of those two files. The release description is [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md).

The installer extracts these files to `C:\Program Files\VMVVPN`:

| File | Source |
|---|---|
| `vmvvpn.exe` | this repository |
| `xray.exe`, `geoip.dat`, `geosite.dat`, `LICENSE-Xray.txt` | Xray-core, MPL-2.0, unmodified |
| `wintun.dll`, `LICENSE-Wintun.txt` | Wintun 0.14.1 prebuilt binary |

Settings, the subscription cache, the rules cache, and logs are stored in `C:\ProgramData\VMVVPN`. The window profile is stored in `%LOCALAPPDATA%\VMVVPN`.

The executable is not code-signed. Windows SmartScreen warns on first launch.

## License

VMVVPN's own code is under the MIT license, copyright 2026 VMV Systems. See [LICENSE](LICENSE).

`xray.exe` and `wintun.dll` are separate files. They are not linked into `vmvvpn.exe`. Xray-core stays MPL-2.0. Modifications of those files must be published. Wintun 0.14.1 stays under the WireGuard LLC prebuilt-binaries terms: it is distributed only inside a program that calls the DLL through the public API. `LICENSE-Xray.txt` and `LICENSE-Wintun.txt` are installed next to those files. The AmneziaWG tunnel links `github.com/amnezia-vpn/amneziawg-go` v3.1.20260814 (MIT) and loads the same `wintun.dll`.

## Other documents

- [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md)
- [docs/WINDOWS_TEST_CHECKLIST.md](docs/WINDOWS_TEST_CHECKLIST.md)
- [docs/STATUS.md](docs/STATUS.md)
- [docs/SHADOWROCKET_SYNTAX.md](docs/SHADOWROCKET_SYNTAX.md)
- [docs/UI_DESIGN.md](docs/UI_DESIGN.md)
- [docs/DECISIONS.md](docs/DECISIONS.md)
