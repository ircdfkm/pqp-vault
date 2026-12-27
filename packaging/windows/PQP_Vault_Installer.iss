#define MyAppName "PQP Vault"
#define MyAppVersion "1.1.0"
#define MyAppPublisher "PQP Vault Open Standard"
#define MyAppExeName "PQP_Vault_Desktop.exe"
#define MyCliExeName "pqp-cli.exe"
#define RepoRoot RemoveBackslashUnlessRoot(ExtractFilePath(SourcePath) + "..\..")

[Setup]
AppId={{8F6D342A-9B7C-4D1E-A532-7C8E91F024B1}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} v{#MyAppVersion} (FIPS 205 Post-Quantum Provenance)
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
LicenseFile={#RepoRoot}\LICENSE.txt
OutputDir={#RepoRoot}\dist\installers
OutputBaseFilename=PQP_Vault_Setup_{#MyAppVersion}_win64
SetupIconFile={#RepoRoot}\assets\pqp_vault.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible arm64
ArchitecturesInstallIn64BitMode=x64compatible arm64
; Supports BOTH non-admin per-user installs AND full Administrator all-user installs!
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesAssociations=yes
ChangesEnvironment=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "addtopath"; Description: "Add pqp-cli.exe to PATH for PowerShell / CMD / CI automation"; GroupDescription: "Command-Line & Explorer Integration:"
Name: "fileassoc"; Description: "Associate .pqp / .pqpkey files & add 'Verify in PQP Vault' to .json right-click menu"; GroupDescription: "Command-Line & Explorer Integration:"

[Files]
Source: "{#RepoRoot}\dist\PQP_Vault\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#RepoRoot}\web\pqp_universal_app.html"; DestDir: "{app}\web"; Flags: ignoreversion
Source: "{#RepoRoot}\README_BUILD_AND_DISTRIBUTE.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName} Desktop"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{#MyAppName} Air-Gapped Browser & QR App"; Filename: "{app}\web\pqp_universal_app.html"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
; 1. Primary double-click file association for .pqp receipts
Root: HKA; Subkey: "Software\Classes\.pqp"; ValueType: string; ValueName: ""; ValueData: "PQPVault.Receipt"; Flags: uninsdeletevalue; Tasks: fileassoc
Root: HKA; Subkey: "Software\Classes\PQPVault.Receipt"; ValueType: string; ValueName: ""; ValueData: "PQP Post-Quantum Provenance Receipt"; Flags: uninsdeletekey; Tasks: fileassoc
Root: HKA; Subkey: "Software\Classes\PQPVault.Receipt\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#MyAppExeName},0"; Tasks: fileassoc
Root: HKA; Subkey: "Software\Classes\PQPVault.Receipt\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" --open ""%1"""; Tasks: fileassoc

; 2. Primary double-click file association for .pqpkey encrypted keyrings
Root: HKA; Subkey: "Software\Classes\.pqpkey"; ValueType: string; ValueName: ""; ValueData: "PQPVault.Keyring"; Flags: uninsdeletevalue; Tasks: fileassoc
Root: HKA; Subkey: "Software\Classes\PQPVault.Keyring"; ValueType: string; ValueName: ""; ValueData: "PQP Encrypted Post-Quantum Keyring"; Flags: uninsdeletekey; Tasks: fileassoc
Root: HKA; Subkey: "Software\Classes\PQPVault.Keyring\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#MyAppExeName},0"; Tasks: fileassoc
Root: HKA; Subkey: "Software\Classes\PQPVault.Keyring\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" --open ""%1"""; Tasks: fileassoc

; 3. Non-intrusive right-click verb on .json so `.pqp.json` & `.epoch.pqp.json` verify in 1 click without hijacking VS Code!
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.json\shell\PQPVaultVerify"; ValueType: string; ValueName: ""; ValueData: "Verify / Open in PQP Vault"; Flags: uninsdeletekey; Tasks: fileassoc
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.json\shell\PQPVaultVerify"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#MyAppExeName},0"; Tasks: fileassoc
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.json\shell\PQPVaultVerify\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" --open ""%1"""; Tasks: fileassoc

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
  RootKey: Integer;
  SubKeyName: string;
begin
  if IsAdminInstallMode() then begin
    RootKey := HKLM;
    SubKeyName := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
  end else begin
    RootKey := HKCU;
    SubKeyName := 'Environment';
  end;
  if not RegQueryStringValue(RootKey, SubKeyName, 'Path', OrigPath) then begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Param) + ';', ';' + Uppercase(OrigPath) + ';') = 0;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  PathVal: string;
  AppDir: string;
  RootKey: Integer;
  SubKeyName: string;
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then begin
    AppDir := ExpandConstant('{app}');
    if NeedsAddPath(AppDir) then begin
      if IsAdminInstallMode() then begin
        RootKey := HKLM;
        SubKeyName := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
      end else begin
        RootKey := HKCU;
        SubKeyName := 'Environment';
      end;
      if not RegQueryStringValue(RootKey, SubKeyName, 'Path', PathVal) then
        PathVal := '';
      if (PathVal <> '') and (PathVal[Length(PathVal)] <> ';') then
        PathVal := PathVal + ';';
      PathVal := PathVal + AppDir;
      RegWriteExpandStringValue(RootKey, SubKeyName, 'Path', PathVal);
    end;
  end;
end;
