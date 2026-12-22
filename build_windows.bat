@echo off
cd /d "%~dp0"
pyinstaller --clean --noconfirm --onefile --windowed --uac-admin ^
  --name "HomeNetGuard" ^
  --paths . ^
  --add-data "templates;templates" ^
  --hidden-import "scapy.layers.l2" ^
  --hidden-import "pystray._win32" ^
  --hidden-import=app.arp_guard --hidden-import=app.vpn_bypass --hidden-import=app.hotspot app/main.py
echo Build complete: dist\HomeNetGuard.exe
pause
