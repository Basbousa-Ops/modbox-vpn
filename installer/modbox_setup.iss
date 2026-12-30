; ModBox VPN Windows Installer (Inno Setup 6)
#define MyAppName "ModBox VPN"
#define MyAppVersion "1.3.18"
#define MyAppPublisher "ModBox"
#define MyAppExeName "ModBoxVPN.exe"
#define MyAppMutex "Local\ModBoxVPN_SingleInstance_v1"
#define WebView2ClientGuid "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

[Setup]
AppId={{7D8E5A21-4C9B-4F30-9A14-8B3F2E6C1A09}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=ModBoxVPN-Setup-{#MyAppVersion}
SetupIconFile=..\assets\modbox.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern
AppMutex={#MyAppMutex}
CloseApplications=force
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
; Frozen ModBoxVPN.exe + Python/WebView2 runtime
Source: "..\dist\ModBoxVPN\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; Web UI assets
Source: "..\ui\*"; DestDir: "{app}\ui"; Flags: ignoreversion recursesubdirs createallsubdirs
; Official sing-box core + Wintun driver
Source: "..\bin\sing-box.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "..\bin\sing-box.sha256"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "..\bin\usque.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "..\bin\wintun.dll"; DestDir: "{app}\bin"; Flags: ignoreversion
; App icons
Source: "..\assets\modbox.ico"; DestDir: "{app}\assets"; Flags: ignoreversion
Source: "..\assets\modbox.png"; DestDir: "{app}\assets"; Flags: ignoreversion
; Default module manifest template
Source: "..\features.json"; DestDir: "{app}"; Flags: ignoreversion
; Pre-cached public rule-sets (if any)
Source: "..\data\rule_sets\*.srs"; DestDir: "{app}\rule_sets"; Flags: ignoreversion skipifsourcedoesntexist

[InstallDelete]
Type: files; Name: "{app}\rule_sets\geosite-category-porn.srs"

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\modbox.ico"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\modbox.ico"; Tasks: desktopicon

[Run]
; Install and start hardened ModBoxVPNHelper Windows service (LocalSystem)
Filename: "sc.exe"; Parameters: "create ModBoxVPNHelper binPath= ""\""{app}\{#MyAppExeName}\"" --helper-service"" start= auto DisplayName= ""ModBox VPN Helper Service"""; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "description ModBoxVPNHelper ""Privileged TUN and WFP Kill Switch helper for ModBox VPN"""; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "failure ModBoxVPNHelper reset= 86400 actions= restart/3000/restart/5000/restart/10000"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "start ModBoxVPNHelper"; Flags: runhidden waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
; Stop and delete ModBoxVPNHelper service, stop running app/core cleanly, revert network mutations, and remove auto-start scheduled task on uninstall
Filename: "sc.exe"; Parameters: "stop ModBoxVPNHelper"; Flags: runhidden waituntilterminated; RunOnceId: "StopHelperSvc"
Filename: "sc.exe"; Parameters: "delete ModBoxVPNHelper"; Flags: runhidden waituntilterminated; RunOnceId: "DelHelperSvc"
Filename: "taskkill.exe"; Parameters: "/F /IM ModBoxVPN.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillModBox"
Filename: "taskkill.exe"; Parameters: "/F /IM sing-box.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillSingBox"
Filename: "taskkill.exe"; Parameters: "/F /IM usque.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillUsque"
Filename: "{app}\{#MyAppExeName}"; Parameters: "--cleanup-network"; Flags: runhidden waituntilterminated; RunOnceId: "CleanupNet"
Filename: "schtasks.exe"; Parameters: "/Delete /TN ModBoxVPN_AutoStart /F"; Flags: runhidden waituntilterminated; RunOnceId: "DelAutoStart"

[Code]
function HasValidWebView2Key(RootKey: Integer; const SubKey: String): Boolean;
var
  Ver: String;
begin
  Result := RegQueryStringValue(RootKey, SubKey, 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0');
end;

function IsWebView2Installed(): Boolean;
var
  SubKeyWow64, SubKeyNative: String;
begin
  SubKeyWow64 := 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{#WebView2ClientGuid}';
  SubKeyNative := 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{#WebView2ClientGuid}';
  Result :=
    HasValidWebView2Key(HKLM, SubKeyWow64) or
    HasValidWebView2Key(HKLM, SubKeyNative) or
    HasValidWebView2Key(HKCU, SubKeyNative);
end;

procedure EnsureWebView2Runtime();
var
  SetupPath: String;
  ResultCode: Integer;
begin
  if IsWebView2Installed() then
    Exit;

  SetupPath := ExpandConstant('{tmp}\MicrosoftEdgeWebview2Setup.exe');
  try
    DownloadTemporaryFile('https://go.microsoft.com/fwlink/p/?LinkId=2124703', 'MicrosoftEdgeWebview2Setup.exe', '', nil);
  except
    // Fallback to PowerShell TLS download in case DownloadTemporaryFile encounters proxy/TLS edge cases
    Exec('powershell.exe',
      '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Invoke-WebRequest -UseBasicParsing -Uri ''https://go.microsoft.com/fwlink/p/?LinkId=2124703'' -OutFile ''' + SetupPath + '''"',
      '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;

  if FileExists(SetupPath) then
  begin
    Exec(SetupPath, '/silent /install', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;

procedure CleanupNetworkState(const ExistingExe: String);
var
  ResultCode: Integer;
  PsScript: String;
begin
  Exec('sc.exe', 'stop ModBoxVPNHelper', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('powershell.exe', '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "for ($i=0; $i -lt 15; $i++) { $s = Get-Service -Name ''ModBoxVPNHelper'' -ErrorAction SilentlyContinue; if (-not $s -or $s.Status -eq ''Stopped'') { break }; Start-Sleep -Milliseconds 350 }"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('sc.exe', 'delete ModBoxVPNHelper', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM ModBoxVPN.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM sing-box.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM usque.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  if (ExistingExe <> '') and FileExists(ExistingExe) then
  begin
    Exec(ExistingExe, '--cleanup-network', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;

  // Defensive sweep for upgrades from older versions (e.g. 1.2.1) without --cleanup-network
  PsScript :=
    'Get-DnsClientNrptRule -ErrorAction SilentlyContinue | ' +
    'Where-Object { $_.Comment -match ''sing-box|ModBoxVPN'' -or ($_.NameServers -join '','') -match ''172\.19\.0\.'' } | ' +
    'Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; ' +
    '$routes = netsh interface ipv4 show route; ' +
    'foreach ($ln in $routes) { ' +
    '  if ($ln -match ''(224\.0\.0\.0/24|224\.0\.0\.251/32)\s+(\d+)'') { ' +
    '    netsh interface ipv4 delete route prefix=$($Matches[1]) interface=$($Matches[2]) store=active | Out-Null ' +
    '  } ' +
    '}; ' +
    '$winJson = Join-Path $env:LOCALAPPDATA ''ModBox VPN\data\windows.json''; ' +
    'if (Test-Path $winJson) { ' +
    '  try { ' +
    '    $wj = Get-Content -Raw $winJson | ConvertFrom-Json; ' +
    '    if ($wj._smart_dns_set_by_modbox -eq $true) { ' +
    '      Remove-ItemProperty -Path ''HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'' -Name ''DisableSmartNameResolution'' -ErrorAction SilentlyContinue; ' +
    '    } ' +
    '  } catch {} ' +
    '}';
  Exec('powershell.exe', '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + PsScript + '"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  CleanupNetworkState(ExpandConstant('{app}\{#MyAppExeName}'));
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    EnsureWebView2Runtime();
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    CleanupNetworkState('');
  end;
end;
