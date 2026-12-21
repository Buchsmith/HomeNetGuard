# HomeNetGuard

Self-hosted, privacy-first home Wi-Fi admin portal and parental control gateway with multi-router support and per-device DNS app blocking.

## Features
- **First-Run Web Setup Wizard (`/setup`)**: Auto-detects network settings and tests router API credentials before saving.
- **Multi-Router Driver Architecture**: Supports **Huawei ONT (HG8546M)**, **Safaricom / ZTE ONT (F660/F670L)**, **TP-Link (Archer/TL-WR)**, and **Universal Mode** (works on any router).
- **Per-Device App Blocker**: Toggle **YouTube**, **TikTok**, **Instagram**, **Facebook**, **Roblox**, **Spotify**, or **X** per device via local DNS sinkhole without cutting off full Wi-Fi.
- **Live Domain Activity (`/activity`)**: Groups noisy subdomains into readable app names and filters background telemetry.
- **Windows System Tray & Standalone `.exe`**: Runs cleanly in the Windows notification area.

## Quick Start (From Source)
1. Install [Npcap](https://npcap.com) (with WinPcap API-compatible mode enabled on Windows).
2. Install dependencies: `pip install -r requirements.txt`
3. Run as Administrator: `python -m app.main`
4. Open `http://127.0.0.1:5050` and set your router's DHCP Primary DNS to your host PC's static LAN IP.

## Build Windows `.exe`
Run `build_windows.bat` to generate `dist\HomeNetGuard.exe`.
