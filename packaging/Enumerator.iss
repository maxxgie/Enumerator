; Enumerator Windows installer (Inno Setup 6).
;
; Build via scripts/build_installer.ps1 or scripts/build_release.ps1:
;   ISCC.exe /DSourceDir=<staged app dir> /DMyAppVersion=<version> packaging/Enumerator.iss
;
; Layout: per-user install under {localappdata}\Programs\Enumerator so
; upgrades never need elevation.  All writable state lives outside the
; install tree (%LOCALAPPDATA%\Enumerator, %APPDATA%\Enumerator), and
; the shipped config/config.yaml template is never overwritten on
; upgrade (onlyifdoesntexist).

#ifndef SourceDir
  #define SourceDir "..\release\app"
#endif
#ifndef MyAppVersion
  #define MyAppVersion "1.0.1"
#endif
#ifndef OutputDir
  #define OutputDir "..\release"
#endif

#define MyAppName "Enumerator"
#define MyAppPublisher "Enumerator"
#define MyAppExeName "Enumerator.exe"

[Setup]
AppId={{8E4A2E4D-6E5B-4C2A-9A37-3F0D5B6C7A21}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
SetupIconFile=enumerator.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=Enumerator-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName={#MyAppName}
CloseApplications=yes
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Excludes: "config\config.yaml,Updater.exe"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\Updater.exe"; DestDir: "{app}"; Flags: ignoreversion restartreplace
Source: "{#SourceDir}\config\config.yaml"; DestDir: "{app}\config"; Flags: onlyifdoesntexist

[Dirs]
Name: "{app}\config"; Flags: uninsneveruninstall

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent
