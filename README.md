# HomeNetGuard

Self-hosted, privacy-first home Wi-Fi admin portal and parental control gateway with 1-click ISP/router auto-detection, mobile PIN access, and per-device DNS app blocking.

## Download

[![Download HomeNetGuard Installer v1.1.0](https://shields.io)](https://github.com)

> Prefer no installation? Download the standalone [HomeNetGuard.exe (v1.1.0)](https://github.com).

## What is New in v1.1.0

- **1-Click ISP & Router Auto-Detect Setup (`/setup`)**: Automatically detects your ISP and router gateway (`Safaricom Home Fibre Huawei/ZTE`, `Zuku / TP-Link`, `Tenda`, `MikroTik`, or `Universal Mode`) and configures a 4-digit mobile PIN.
- **Friendly Light Mode Mobile & Desktop UI**: Responsive consumer cards with recognizable app icons (**YouTube**, **TikTok**, **Instagram**, **Facebook**, **Roblox**, **Spotify**, **X**), automatic brand detection (`Samsung`, `Apple`, `Tecno`, `Infinix`, `Huawei`), and gateway/host protection.
- **Automatic Wi-Fi Bedtime & Study Schedules**: Set daily auto-block and auto-unblock hours per device.
- **Timed Guest Wi-Fi Passes & 1-Tap Pause All Guests**: Grant `1h`, `24h`, or `3d` expiring Wi-Fi access to visitors or freeze all untrusted guest devices in one tap.
- **New Intruder Alerts & VPN Coexistence**: Highlights newly joined devices immediately and automatically bypasses local LAN firewall blocks from desktop VPN clients.

- **1-Click Wi-Fi Name & Password Changer (`/wifi-settings`)**: Update your router Wi-Fi SSID and password straight from your phone or PC without logging into the ISP admin panel.
- **M-Pesa STK Push & Voucher Guest Hotspot (`/hotspot`)**: Self-serve guest Wi-Fi splash page (`1h`, `24h`, `7d` packages) with Safaricom Daraja M-Pesa STK Push checkout and instant `WIFI-XXXX` voucher code generation and redemption.

## Quick Start

1. Install [Npcap](https://npcap.com) (with **WinPcap API-compatible mode** enabled on Windows).
2. Download and run **`HomeNetGuard.exe`** (accept the UAC prompt so it can scan your LAN and manage router rules).
3. Open **`http://127.0.0.1:5050`** on your PC (or **`http://<YOUR-PC-IP>:5050`** on your phone using your 4-digit PIN).
4. Click **Auto-Detect My ISP & Router** in the Setup Wizard and start managing your Wi-Fi.
