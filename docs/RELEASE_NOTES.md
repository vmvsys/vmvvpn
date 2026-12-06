# VMVVPN

The build stamp is `DDMMYYHHmm` in Moscow time (for example, `2011261822` is 20 November 2026, 18:22) and matches the release name.

Windows `FileVersion` and `ProductVersion` are four 16-bit fields from that same stamp: day, month, year, and `HHmm`. One field cannot hold all ten digits. The in-app label stays the full stamp.

Russian translation: [ru.md](ru.md).

## What is new in this build

Every accepted VLESS profile from a subscription is kept. A Reality fingerprint is no longer dropped when it is not `chrome`, `firefox`, or `safari`. An empty `fp` stays `chrome`. If `sni` is omitted and the host is a domain name, that host is used as `serverName`. An explicit `sni` is left unchanged. A host that is already an IP keeps a Client Hello without SNI. An `fm` parameter is passed through to `finalmask` and is not invented when absent.

The server menu colors every loaded profile on its own row and shows that server's name and ping. There is no separate list under the menu. Green: VLESS Reality with `fp` empty, `chrome`, `firefox`, or `safari`, and a non-empty `sni` (or `peer`). Yellow: Reality with `fp=ios` or `fp=qq`. That fingerprint is old and has no X25519MLKEM768. The link should use `chrome`, `firefox`, or `safari`. Red: `fp=random` or `fp=randomized` (synthetic, not a browser). Red: Reality with an empty `sni` when the host is an IP. Red: `security` empty or `none` (plain VLESS, no TLS). `security=tls`, such as VLESS XHTTP behind nginx, is not marked. An empty `sni` on a domain host is not marked. A profile that is not the one in use is still classified.

Settings uses one refresh period for the subscription and the rules.

The rules line follows the UI language. In English it reads: Rules: applied N, approximate M, skipped K.

Quit closes the window, then stops the Windows service, then exits the process. The next launch checks the service and starts it when it is stopped, before the window opens. The window does not stay on "No link to the service" when the service can be started. The menu item is Quit. The interface is English unless the Windows UI language is Russian, or Settings chooses Russian. The settings button checks a rule. In rules mode, the line under the connect button no longer says that the whole internet goes through the VPN. The hint stays on one line when the window is wide enough. From the top: the connect button, the protection status and its hint, one blank row, then Mode, then the server and the rest. The space between Mode and Server matches the gap between Server and the rows under it.

VPN client for Windows 11 x64: a service, a tray icon, and a window. One installer, `VMVVPN-Setup.exe`.

## What is inside

- System VPN through Xray (TUN, Wintun). VLESS: raw, XHTTP (auto / packet-up / stream-up / stream-one), reality/tls, vision flow, UDP through XUDP.
- Subscription (base64, plain text, 3x-ui JSON) and Shadowrocket-syntax rules, with auto-update, a check, and a cache.
- Modes: By rules / Everything through the VPN / Everything direct. A rule check, a route log, and one-file diagnostics.
- Speed and traffic, IP through the VPN, server ping, Windows notifications, Kill Switch.
- Automatic geoip/geosite updates, and autostart for the service and the tray icon.

## Install

1. Copy `VMVVPN-Setup.exe` to a Windows 11 x64 PC and check the checksum: `certutil -hashfile VMVVPN-Setup.exe SHA256` (the value is in `VMVVPN-Setup.exe.sha256`).
2. Double-click the file. The file is **unsigned**: SmartScreen shows a warning. Choose More info, then Run anyway.
3. Confirm the single UAC prompt. In the window, paste the subscription link (and the rules link if you want) and press the large button.

Installing over an older version is fine: settings are kept.

## Notes

- Antivirus software may flag `xray.exe` (a known property of Xray). The program does not add Defender exclusions.
- Checked on one Windows 11 computer. The remaining checks are in `docs/WINDOWS_TEST_CHECKLIST.md`.
- Contents and licenses: Xray-core (MPL-2.0), Wintun 0.14.1 (Wintun license: distributed with a program that uses its public API). The license texts sit next to the program.
- The repository is private and meant for personal use. The project license is not chosen.
