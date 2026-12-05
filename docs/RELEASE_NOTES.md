# VMVVPN

The build stamp is `DDMMYYHHmm` in Moscow time (for example, `2011261822` is 20 November 2026, 18:22) and matches the release name.

Windows `FileVersion` and `ProductVersion` are four 16-bit fields from that same stamp: day, month, year, and `HHmm`. One field cannot hold all ten digits. The in-app label stays the full stamp.

Russian translation: [ru.md](ru.md).

## What is new in this build

If a Reality link omits `sni` and the host is a domain name, that host is used as `serverName`. An explicit `sni` is left unchanged. A host that is already an IP keeps the documented Client Hello without SNI. An `fm` parameter is passed through to `finalmask` and is not invented when absent. For Reality, a non-empty `fp` other than `chrome`, `firefox`, or `safari` is rejected. An empty `fp` stays `chrome`.

VPN client for Windows 11 x64: a service, a tray icon, and a window. One installer, `VMVVPN-Setup.exe`.

## What is inside

- System VPN through Xray (TUN, Wintun). VLESS: raw, XHTTP (auto / packet-up / stream-up / stream-one), reality/tls, vision flow, UDP through XUDP.
- Subscription (base64, plain text, 3x-ui JSON) and Shadowrocket-syntax rules, with auto-update, a check, and a cache.
- Modes: By rules / Everything through the VPN / Everything direct. A "where would this site go" check, a route log, and one-file diagnostics.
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
