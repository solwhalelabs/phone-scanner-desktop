# SolWhale Desktop

Local-only desktop security toolkit by **SolWhale Labs** for macOS, Windows, and Linux. Runs on `127.0.0.1` with zero accounts and zero cloud storage — all backups, scan results, passwords, and cleaned photos stay on your machine.

App page & downloads: https://solwhalelabs.com/nullspy/

## Included Tools

### Phone Spyware
- **iPhone Backup Scanner:** Inspects unencrypted local Finder/iTunes backups (`Manifest.db`, SMS, Safari history, and `.mobileconfig` profiles) against 1,438 Amnesty Tech NSO Pegasus indicators.
- **App Privacy Report (`.ndjson`):** Local domain check for iPhone App Privacy Report exports.
- **Android USB (ADB):** Flags sideloaded user apps, active Accessibility Services + Device Administrators, high-risk permission combinations, and 614 known stalkerware packages.

### Phone Hardening
- **Hardening Check:** Reads a local iPhone backup folder (`Manifest.plist`, `Info.plist`, `Status.plist`) to show whether backup encryption is on, the iOS version, and any configuration profiles or custom certificates. For an authorised Android phone over USB it reads USB and wireless debugging, Developer options, bootloader lock, OEM unlocking, storage encryption, screen lock, and user-added certificates.
- **Persistence Inspector:** Lists Android device admins, enabled Accessibility services, sideloaded apps, and VPN or proxy settings over USB, and lists configuration profiles plus enterprise or unknown app identifiers from an iPhone backup.
- **Lockdown Guide:** iPhone and Android checklist covering Lockdown Mode, blocking USB accessories while locked, resetting trusted computers, turning off USB debugging, and encrypting local backups. Progress is saved locally in your browser.

### Local Toolkit
- **Room Sweep (LAN Scanner):** Scans your local Wi-Fi/LAN subnet via ARP and TCP port probes, highlighting live devices, open ports, and router hardening checks.
- **PassGen:** Cryptographic (`crypto/rand`) password and passphrase generator with bit-entropy readout and one-click copy.
- **Scam Shield:** URL and domain check for punycode/homographs, brand lookalikes, risky TLDs, embedded spyware indicators, DNS, TLS certificates, and redirects.
- **Photo GPS Cleaner:** Lossless local JPEG & PNG metadata and EXIF/GPS stripper with instant clean download.

## Usage

### Local Web UI (default)
Run the binary to launch the local dark UI on `127.0.0.1` and open your browser:

```bash
./solwhale-desktop-v2.1.0-linux-amd64
```

### CLI Mode
```bash
# Scan an iPhone App Privacy Report
./solwhale-desktop --ndjson ~/Downloads/App_Privacy_Report.ndjson

# Scan an unencrypted local iPhone backup folder
./solwhale-desktop --iphone-backup "/path/to/MobileSync/Backup/<device-id>"

# Scan a USB-connected Android device via adb
./solwhale-desktop --adb

# Add --json for machine-readable output
./solwhale-desktop --ndjson report.ndjson --json
```

## Building from Source

```bash
go test -v ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o solwhale-desktop .
```

## Indicator Sources & Scope
- **iPhone domain indicators (1,438 verbatim):** Amnesty International Security Lab — NSO Group Pegasus investigation (18 July 2021): `https://raw.githubusercontent.com/AmnestyTech/investigations/master/2021-07-18_nso/domains.txt`
- **Android stalkerware package indicators (614 verbatim exact package IDs):** AssoEchap / Coalition Against Stalkerware — `https://github.com/AssoEchap/stalkerware-indicators` (commit `426156175adc84af7fbdd41486c046f9ecb40436`, dated `2026-10-20`, `ioc.yaml`).
- **Privacy policy:** https://solwhalelabs.com/privacy/#phone-scanner
- **Scope note:** No match does not prove a device is uncompromised.

## Licence
MIT — © 2026 SolWhale Labs.
