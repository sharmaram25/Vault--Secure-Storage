; Vault installer (Inno Setup 6). Built by scripts/build-installer.ps1; see README.
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#ifndef Arch
  #define Arch "x64"
#endif
#ifndef SourceDir
  #define SourceDir "..\artifacts\win-" + Arch
#endif

[Setup]
AppId={{6E2B7C1A-4F4E-4C1B-9B7E-0F5D2A9C3E71}
AppName=Vault
AppVersion={#AppVersion}
AppVerName=Vault {#AppVersion}
AppPublisher=sharmaram25
AppPublisherURL=https://github.com/sharmaram25/Vault--Secure-Storage
AppSupportURL=https://github.com/sharmaram25/Vault--Secure-Storage/issues
VersionInfoVersion={#AppVersion}
VersionInfoDescription=Vault offline encrypted vault installer
; Program Files (admin) so the binaries cannot be replaced by non-admin malware running as the user.
PrivilegesRequired=admin
DefaultDirName={autopf}\Vault
DefaultGroupName=Vault
DisableProgramGroupPage=yes
#if Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
; Windows 10 2004+ (needed for screen-capture exclusion).
MinVersion=10.0.19041
OutputDir=..\artifacts\release
OutputBaseFilename=Vault-Setup-{#Arch}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\Vault.exe
UninstallDisplayName=Vault (offline encrypted vault)
CloseApplications=yes

[Tasks]
Name: "firewall"; Description: "Block all network access for Vault in Windows Firewall (recommended)"; GroupDescription: "Security:"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Excludes: "SHA256SUMS.txt"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\scripts\Block-VaultNetwork.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Vault"; Filename: "{app}\Vault.exe"; Comment: "Offline encrypted vault"
Name: "{autodesktop}\Vault"; Filename: "{app}\Vault.exe"; Tasks: desktopicon

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\Block-VaultNetwork.ps1"" -ExePath ""{app}\Vault.exe"""; \
  StatusMsg: "Adding Windows Firewall rules…"; Flags: runhidden waituntilterminated; Tasks: firewall
Filename: "{app}\Vault.exe"; Description: "{cm:LaunchProgram,Vault}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -Command ""Get-NetFirewallRule -Group 'Vault (offline)' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"""; \
  Flags: runhidden waituntilterminated; RunOnceId: "RemoveVaultFirewallRules"

[Code]
// Verify the installed copy: process hardening + cryptographic known-answer tests. Vaults are never touched.
procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    if not Exec(ExpandConstant('{app}\Vault.exe'), '--self-test', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      MsgBox('Vault was installed, but its security self-test reported a problem (code ' + IntToStr(ResultCode) + '). Run "Vault.exe --self-test" for details.', mbError, MB_OK);
  end;
end;
