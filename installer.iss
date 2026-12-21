[Setup]
AppName=HomeNetGuard
AppVersion=1.1.0
DefaultDirName={autopf}\HomeNetGuard
DefaultGroupName=HomeNetGuard
OutputDir=release_pkg
OutputBaseFilename=HomeNetGuard_Setup_v1.1.0
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin

[Files]
Source: "dist\HomeNetGuard.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "HomeNetGuard_Product_Description_v1.1.0.pdf"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\HomeNetGuard"; Filename: "{app}\HomeNetGuard.exe"
Name: "{autodesktop}\HomeNetGuard"; Filename: "{app}\HomeNetGuard.exe"

[Run]
Filename: "{app}\HomeNetGuard.exe"; Description: "Launch HomeNetGuard now"; Flags: nowait postinstall skipifsilent
