# VMVVPN

Author: VMV Systems. Site: https://vmvsys.net. Email: max@vmvsys.net.

Russian translation: [ru.md](ru.md).

## Build stamp

The stamp is `DDMMYYHHmm` in Europe/Moscow. `2011261822` is 20 November 2026, 18:22. The stamp is the release name.

Windows `FileVersion` and `ProductVersion` are four 16-bit fields from that stamp: day, month, year, and `HHmm`. One field cannot hold all ten digits. The label inside the program keeps the full stamp. The version resource names the company as VMV Systems.

## Changes in this build

A subscription may include `wireguard://` from 3x-ui and an AmneziaWG `vpn://` conf. An ordinary WireGuard profile is started with the Windows WireGuard driver API in `wireguard.dll`. A profile with AmneziaWG junk or a non-default header is started with the AmneziaWG Windows tunnel (`IpcSet` on `amneziawg-go`, over Wintun, then the official address and route setup). VLESS is unchanged. An xray `fm` finalmask stays in the server list and is not opened.

Every accepted VLESS profile from a subscription is kept. A Reality fingerprint is kept when it is not `chrome`, `firefox`, or `safari`. An empty `fp` stays `chrome`. If `sni` is omitted and the host is a domain name, that host is used as `serverName`. An explicit `sni` is left unchanged. A host that is already an IP keeps a Client Hello without SNI. An `fm` parameter is passed through to `finalmask`. It is not added when the link has none.

The server menu colors every loaded profile on its own row and shows that server's name and ping. There is no separate list under the menu.

- Green: VLESS Reality with `fp` empty, `chrome`, `firefox`, or `safari`, and a non-empty `sni` (or `peer`).
- Yellow: Reality with `fp=ios` or `fp=qq`. That fingerprint is old and has no X25519MLKEM768. Use `chrome`, `firefox`, or `safari`.
- Red: `fp=random` or `fp=randomized`.
- Red: Reality with an empty `sni` when the host is an IP.
- Red: `security` empty or `none` (plain VLESS, no TLS).

`security=tls` is not marked. An empty `sni` on a domain host is not marked. A profile that is not the one in use is still classified.

Settings uses one refresh period for the subscription and the rules. The rules line follows the UI language. In English it reads: Rules: applied N, approximate M, skipped K.

Quit closes the window, stops the Windows service, then exits the process. The next launch checks the service and starts it when it is stopped, before the window opens. The window does not stay on "No link to the service" when the service can be started. The menu item is Quit.

The interface is English unless the Windows UI language is Russian, or Settings chooses Russian. The settings button checks a rule. In rules mode, the line under the connect button does not say that the whole internet goes through the VPN. The hint stays on one line when the window is wide enough. From the top: the connect button, the protection status and its hint, one blank row, then Mode, then the server and the rows under it. The space between Mode and Server matches the gap between Server and those rows.

## Package

VPN client for Windows 11 x64. One installer: `VMVVPN-Setup.exe`.

- System VPN through Xray (TUN, Wintun). VLESS: raw, XHTTP (auto, packet-up, stream-up, stream-one), Reality or TLS, vision flow, UDP through XUDP.
- Subscription (base64, plain text, or 3x-ui JSON) and Shadowrocket-syntax rules, with refresh, a check, and a cache.
- Modes: By rules, Everything through the VPN, Everything direct. A rule check, a route log, and one-file diagnostics.
- Speed and traffic for the session, IP through the VPN, server ping, Windows notifications, Kill Switch.
- geoip and geosite refresh. The service and the tray icon start with Windows.

## Install

1. Copy `VMVVPN-Setup.exe` to a Windows 11 x64 PC. Check `certutil -hashfile VMVVPN-Setup.exe SHA256` against `VMVVPN-Setup.exe.sha256`.
2. Run the file. It is unsigned. SmartScreen warns. Choose More info, then Run anyway.
3. Confirm the UAC prompt. In the window, paste the subscription link and, if wanted, the rules link, then press the large button.

Installing over an older version keeps settings.

## Notes

- Antivirus software may flag `xray.exe`. The program does not add Defender exclusions.
- Checked on one Windows 11 computer. Further checks are in [WINDOWS_TEST_CHECKLIST.md](WINDOWS_TEST_CHECKLIST.md).
- VMVVPN's own code is MIT, copyright 2026 VMV Systems. See [LICENSE](../LICENSE).
- Xray-core is MPL-2.0. Wintun 0.14.1 is distributed with a program that uses its public API. The license texts are installed next to the program.
