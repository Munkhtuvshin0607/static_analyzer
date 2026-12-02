#define MyAppName "static_analyzer"
#define MyAppVersion "6.1.1"
#define MyAppExeName "static_analyzer.exe"

[Setup]
AppId={{681C8B5B-72CC-47BD-A2EC-C5E08D1AF80B}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=Arthur Projects
DefaultDirName={localappdata}\Programs\static_analyzer
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
UsePreviousAppDir=no
DisableProgramGroupPage=yes
DisableDirPage=yes
DisableReadyPage=yes
DisableWelcomePage=yes
PrivilegesRequiredOverridesAllowed=none
OutputDir=..\release
OutputBaseFilename=static_analyzer_Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
UninstallDisplayIcon={app}\{#MyAppExeName}
SetupIconFile=..\assets\app.ico

[Files]
Source: "..\dist\static_analyzer\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{userdesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent
