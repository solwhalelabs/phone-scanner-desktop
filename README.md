# NullSpy (Desktop)

Local-only desktop spyware scanner by **SolWhale Labs** for checking iPhone backups, iPhone App Privacy Reports (`.ndjson`), and connected Android devices (via ADB) on your own computer.

- **Zero cloud upload:** Everything runs locally on `127.0.0.1`. No telemetry, no accounts, no network calls during scans.
- **Embedded indicators:** Includes the 1,438 Amnesty Tech NSO Pegasus domain indicators (`2021-07-18`) verbatim, plus 614 verbatim Android stalkerware package identifiers from AssoEchap / Coalition Against Stalkerware.
- **Cross-platform:** Single static Go binary (zero CGO) for macOS (Apple Silicon & Intel), Windows (`.exe`), and Linux.


App page & downloads: https://solwhalelabs.com/nullspy/

## What It Checks

### 1. iPhone Local Backup
- Auto-detects default macOS and Windows Finder/iTunes backup folders (or accepts any custom folder path).
- Detects encrypted backups cleanly and prompts you if an unencrypted local backup is needed.
- Inspects `Manifest.db`, SMS messages (`Library/SMS/sms.db`), Safari history (`Library/Safari/History.db`), and installed configuration profiles (`.mobileconfig` / `ConfigurationProfiles`) for MDM, managed VPN, custom root certificates, traffic proxies, and Amnesty indicator domains.

### 2. iPhone App Privacy Report (`.ndjson`)
- Export from your iPhone: `Settings → Privacy & Security → App Privacy Report → Export`.
- Drop the `.ndjson` file into the local UI (or pass `--ndjson`) to match contacted domains locally against the 1,438 Amnesty indicators.

### 3. Connected Android (ADB)
- Queries an authorised USB-connected Android phone using local `adb`.
- Flags sideloaded (non-Play-Store) user apps, active Accessibility Services + Device Administrators, high-risk permission combinations (Accessibility/Overlay with SMS, Call Log, or Audio), and known stalkerware packages.

## Usage

### Local Web UI (default)
Run the binary to launch the local dark UI on `127.0.0.1` (random local port) and open your browser:

```bash
./nullspy-desktop
```

### CLI Mode
```bash
# Scan an iPhone App Privacy Report
./nullspy-desktop --ndjson ~/Downloads/App_Privacy_Report.ndjson

# Scan an unencrypted local iPhone backup folder
./nullspy-desktop --iphone-backup "/path/to/MobileSync/Backup/<device-id>"

# Scan a USB-connected Android device via adb
./nullspy-desktop --adb

# Add --json for machine-readable output
./nullspy-desktop --ndjson report.ndjson --json
```

## Building from Source

```bash
go test -v ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o nullspy-desktop .
```

## Indicator Sources & Scope
- **iPhone domain indicators (1,438 verbatim):** Amnesty International Security Lab — NSO Group Pegasus investigation (18 July 2021): `https://raw.githubusercontent.com/AmnestyTech/investigations/master/2021-07-18_nso/domains.txt`
- **Android stalkerware package indicators (614 verbatim exact package IDs):** AssoEchap / Coalition Against Stalkerware — `https://github.com/AssoEchap/stalkerware-indicators` (commit `426156175adc84af7fbdd41486c046f9ecb40436`, dated `2026-10-20`, `ioc.yaml`).
- **Privacy policy:** https://solwhalelabs.com/privacy/#phone-scanner
- **Scope note:** No match does not prove a device is uncompromised.

## Licence
MIT — SolWhale Labs
