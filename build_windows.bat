@echo off
cd /d "%~dp0"
pyinstaller --noconfirm --onefile --windowed --uac-admin ^
  --name "HomeNetGuard" ^
  --add-data "templates;templates" ^
  --hidden-import "scapy.layers.l2" ^
  --hidden-import "pystray._win32" ^
  app/main.py
echo Build complete: dist\HomeNetGuard.exe
pause
