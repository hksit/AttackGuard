; Inno Setup script for AttackGuard (https://jrsoftware.org/isinfo.php, free for commercial use).
; Build:  iscc /DAppVersion=0.2.0 packaging\windows\attackguard.iss
; Signing: pass /DSignTool=1 and configure a sign tool named "agsign" in Inno Setup (see RELEASE-CHECKLIST.md).
#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif
#define Root "..\.."

[Setup]
AppId={{7B3E4F0A-9C2D-4E61-A8B5-3F1D2C9E7A40}
AppName=AttackGuard
AppVersion={#AppVersion}
AppVerName=AttackGuard {#AppVersion}
AppPublisher=AttackGuard
AppPublisherURL=https://example.com/attackguard
AppSupportURL=https://example.com/attackguard/support
DefaultDirName={autopf}\AttackGuard
DefaultGroupName=AttackGuard
DisableProgramGroupPage=yes
LicenseFile={#Root}\LICENSE.txt
OutputDir={#Root}\dist
OutputBaseFilename=AttackGuard-{#AppVersion}-windows-x64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
ChangesEnvironment=yes
CloseApplications=yes
UninstallDisplayName=AttackGuard
UninstallDisplayIcon={app}\attackguard.exe
SetupLogging=yes
#ifdef SignTool
SignTool=agsign
SignedUninstaller=yes
#endif

[Tasks]
Name: "addtopath"; Description: "Add the attackguard command to PATH"; Flags: checkedonce
Name: "enableaudit"; Description: "Turn on the Windows logging AttackGuard needs (logon auditing, firewall drop log)"; Flags: checkedonce

[Files]
Source: "{#Root}\dist\attackguard\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#Root}\packaging\windows\WinSW-x64.exe"; DestDir: "{app}"; DestName: "attackguard-service.exe"; Flags: ignoreversion
Source: "{#Root}\packaging\windows\attackguard-service.xml"; DestDir: "{app}"; Flags: ignoreversion
; optional central console service (installed only when an admin sets up a console on this machine)
Source: "{#Root}\packaging\windows\WinSW-x64.exe"; DestDir: "{app}"; DestName: "attackguard-console-service.exe"; Flags: ignoreversion
Source: "{#Root}\packaging\windows\attackguard-console-service.xml"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Root}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Root}\LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Root}\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
Name: "{commonappdata}\AttackGuard"
Name: "{commonappdata}\AttackGuard\logs"

[Icons]
Name: "{group}\AttackGuard Dashboard"; Filename: "powershell.exe"; Parameters: "-NoProfile -WindowStyle Hidden -Command ""Start-Process -FilePath '{app}\attackguard.exe' -ArgumentList 'open' -Verb RunAs -WindowStyle Hidden"""; IconFilename: "{app}\attackguard.exe"
Name: "{group}\AttackGuard ASD Hardening Report"; Filename: "{cmd}"; Parameters: "/k ""{app}\attackguard.exe"" harden"; WorkingDir: "{app}"
Name: "{group}\AttackGuard Security Check (audit)"; Filename: "{cmd}"; Parameters: "/k ""{app}\attackguard.exe"" audit"; WorkingDir: "{app}"
Name: "{group}\AttackGuard Settings"; Filename: "notepad.exe"; Parameters: """{commonappdata}\AttackGuard\attackguard.json"""
Name: "{group}\Uninstall AttackGuard"; Filename: "{uninstallexe}"

[Registry]
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\attackguard.exe"; Parameters: "init --system"; Flags: runhidden waituntilterminated; StatusMsg: "Writing default settings..."
; Settings, alert history and the dashboard key: Administrators and SYSTEM only
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AttackGuard"" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F"; Flags: runhidden waituntilterminated
Filename: "{sys}\auditpol.exe"; Parameters: "/set /subcategory:""Logon"" /success:enable /failure:enable"; Flags: runhidden; Tasks: enableaudit
Filename: "{sys}\auditpol.exe"; Parameters: "/set /subcategory:""User Account Management"" /success:enable /failure:enable"; Flags: runhidden; Tasks: enableaudit
Filename: "{sys}\auditpol.exe"; Parameters: "/set /subcategory:""Security Group Management"" /success:enable"; Flags: runhidden; Tasks: enableaudit
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Set-NetFirewallProfile -All -LogBlocked True -LogMaxSizeKilobytes 16384"""; Flags: runhidden; Tasks: enableaudit
Filename: "{app}\attackguard.exe"; Parameters: "baseline"; Flags: runhidden; StatusMsg: "Recording important files..."
; Fleet roll-out: AttackGuard-setup.exe /VERYSILENT /ENROLL=<token from the console's "Add machines" page>
Filename: "{app}\attackguard.exe"; Parameters: "agent enroll {param:ENROLL}"; Flags: runhidden waituntilterminated; StatusMsg: "Connecting to the AttackGuard Console..."; Check: HasEnrollToken
Filename: "{app}\attackguard-service.exe"; Parameters: "install"; Flags: runhidden waituntilterminated; StatusMsg: "Installing the AttackGuard service..."
Filename: "{app}\attackguard-service.exe"; Parameters: "start"; Flags: runhidden waituntilterminated; StatusMsg: "Starting the AttackGuard service..."
Filename: "{app}\attackguard.exe"; Parameters: "harden"; Flags: runhidden waituntilterminated; StatusMsg: "Running the ASD Essential Eight check..."
Filename: "{app}\attackguard.exe"; Parameters: "open"; Description: "Open the AttackGuard dashboard"; Flags: postinstall nowait skipifsilent runhidden

[UninstallRun]
Filename: "{app}\attackguard-console-service.exe"; Parameters: "stop"; Flags: runhidden waituntilterminated; RunOnceId: "StopConsole"
Filename: "{app}\attackguard-console-service.exe"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "DelConsole"
Filename: "{app}\attackguard-service.exe"; Parameters: "stop"; Flags: runhidden waituntilterminated; RunOnceId: "StopSvc"
Filename: "{app}\attackguard-service.exe"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "DelSvc"
Filename: "{app}\attackguard.exe"; Parameters: "unblock --all"; Flags: runhidden waituntilterminated; RunOnceId: "Unblock"
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Get-NetFirewallRule -DisplayName 'AttackGuard block *' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"""; Flags: runhidden; RunOnceId: "FwClean"

[Code]
const EnvKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

function NeedsAddPath(Dir: string): Boolean;
var Path: string;
begin
  if not RegQueryStringValue(HKLM, EnvKey, 'Path', Path) then begin Result := True; exit; end;
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Path) + ';') = 0;
end;

procedure RemoveFromPath(Dir: string);
var Path: string; P: Integer;
begin
  if not RegQueryStringValue(HKLM, EnvKey, 'Path', Path) then exit;
  P := Pos(';' + Uppercase(Dir), Uppercase(Path));
  if P > 0 then begin
    Delete(Path, P, Length(Dir) + 1);
    RegWriteExpandStringValue(HKLM, EnvKey, 'Path', Path);
  end;
end;

function HasEnrollToken: Boolean;
begin
  Result := ExpandConstant('{param:ENROLL}') <> '';
end;

// Upgrade: stop the running service before files are replaced.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var Code: Integer;
begin
  if FileExists(ExpandConstant('{app}\attackguard-service.exe')) then begin
    Exec(ExpandConstant('{app}\attackguard-service.exe'), 'stop', '', SW_HIDE, ewWaitUntilTerminated, Code);
    Exec(ExpandConstant('{app}\attackguard-service.exe'), 'uninstall', '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
  if FileExists(ExpandConstant('{app}\attackguard-console-service.exe')) then
    Exec(ExpandConstant('{app}\attackguard-console-service.exe'), 'stop', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    RemoveFromPath(ExpandConstant('{app}'));
  if CurUninstallStep = usPostUninstall then begin
    if (not UninstallSilent) and
       (MsgBox('Also delete AttackGuard settings and alert history?' #13#10 +
               ExpandConstant('{commonappdata}\AttackGuard'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES) then
      DelTree(ExpandConstant('{commonappdata}\AttackGuard'), True, True, True);
  end;
end;
