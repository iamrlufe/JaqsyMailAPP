; Compile with Inno Setup 6 after staging target/package/windows.
#ifndef AppVersion
  #error AppVersion must be supplied
#endif
#ifndef NativeVersion
  #error NativeVersion must be supplied
#endif
#ifndef Arch
  #error Arch must be supplied: x64 or arm64
#endif
; x64compatible also admits Arm64 Windows 11, which runs x64 apps under
; emulation; the arm64 installer is native there.
#if Arch == "x64"
  #define Architectures "x64compatible"
#elif Arch == "arm64"
  #define Architectures "arm64"
#else
  #error Arch must be x64 or arm64
#endif

[Setup]
AppId={{B3F4C53F-77C7-4639-9938-C01A21F4A0B9}
AppName=Jaqsy Mail
AppVersion={#AppVersion}
VersionInfoVersion={#NativeVersion}
AppPublisher=Jaqsy
AppPublisherURL=https://jaqsy.kz
DefaultDirName={localappdata}\Programs\Jaqsy Mail
PrivilegesRequired=lowest
ArchitecturesAllowed={#Architectures}
ArchitecturesInstallIn64BitMode={#Architectures}
MinVersion=10.0
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\jaqsy-mail.exe
SetupIconFile=..\..\resources\app-icon\jaqsy-mail.ico
OutputDir=..\..\target
OutputBaseFilename=jaqsy-mail-windows-{#Arch}-setup
Compression=lzma2
SolidCompression=yes
; The library of the Windows-style look is the app built again, and most of
; its bytes are the program's. The compressor finds them only while the
; program's start is still in its dictionary, so the dictionary is larger
; than either file. The Windows job checks that it still is. Setup then
; takes this much memory while it installs, and the compiler, a 32-bit
; program, compresses in a process of its own to have the memory.
LZMADictionarySize=262144
LZMAUseSeparateProcess=yes
WizardStyle=modern
CloseApplications=yes
; Tell Windows about the mail link handler below on install and uninstall.
ChangesAssociations=yes

[Files]
Source: "..\..\target\package\windows\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

; Offered as the default email app in Settings > Apps > Default apps. Only
; the user can make it the default, so the shared mailto key is left alone.
; The link is the whole command line after the option, as
; src/mailto_links.rs requires. src/default_email_app.rs writes the same
; layout under other names for the portable build.
[Registry]
Root: HKA; Subkey: "Software\Classes\JaqsyMail.Url.mailto"; ValueType: string; ValueName: ""; ValueData: "Jaqsy Mail email link"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\JaqsyMail.Url.mailto"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "Jaqsy Mail email link"
Root: HKA; Subkey: "Software\Classes\JaqsyMail.Url.mailto\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\jaqsy-mail.exe"",0"
Root: HKA; Subkey: "Software\Classes\JaqsyMail.Url.mailto\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\jaqsy-mail.exe"" --mailto ""%1"""
Root: HKA; Subkey: "Software\Clients\Mail\Jaqsy Mail"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Clients\Mail\Jaqsy Mail\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Jaqsy Mail"
Root: HKA; Subkey: "Software\Clients\Mail\Jaqsy Mail\Capabilities"; ValueType: string; ValueName: "ApplicationDescription"; ValueData: "Native, offline-first email client"
Root: HKA; Subkey: "Software\Clients\Mail\Jaqsy Mail\Capabilities"; ValueType: string; ValueName: "ApplicationIcon"; ValueData: """{app}\jaqsy-mail.exe"",0"
Root: HKA; Subkey: "Software\Clients\Mail\Jaqsy Mail\Capabilities\URLAssociations"; ValueType: string; ValueName: "mailto"; ValueData: "JaqsyMail.Url.mailto"
Root: HKA; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "Jaqsy Mail"; ValueData: "Software\Clients\Mail\Jaqsy Mail\Capabilities"; Flags: uninsdeletevalue
; Windows that open links belong to the app's taskbar button.
Root: HKA; Subkey: "Software\Classes\JaqsyMail.Url.mailto"; ValueType: string; ValueName: "AppUserModelID"; ValueData: "Jaqsy.JaqsyMail"

; New-mail notifications: the class Windows starts the app through when a
; notification or one of its buttons is clicked, also after the app has quit.
; The Start menu shortcut below names it with the app id the toasts use; the
; app checks this command to tell the installed copy from a portable one.
; Both are in src/notifications/windows.rs.
Root: HKA; Subkey: "Software\Classes\CLSID\{{ED445996-CA23-4190-9817-4AABA2693036}"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\CLSID\{{ED445996-CA23-4190-9817-4AABA2693036}\LocalServer32"; ValueType: string; ValueName: ""; ValueData: """{app}\jaqsy-mail.exe"" --toast-activated"
; The app registers its app id for notifications itself, at every start, with
; a picture of the chosen icon. Setup only removes both with the app. The
; picture's folder also holds the app's cache and a portable copy's picture, so
; the rest of it stays.
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\Jaqsy.JaqsyMail"; Flags: dontcreatekey uninsdeletekey

[UninstallDelete]
Type: files; Name: "{localappdata}\jaqsy-mail\notification-icon-Jaqsy.JaqsyMail.png"

[Icons]
Name: "{userprograms}\Jaqsy Mail"; Filename: "{app}\jaqsy-mail.exe"; AppUserModelID: "Jaqsy.JaqsyMail"; AppUserModelToastActivatorCLSID: "ED445996-CA23-4190-9817-4AABA2693036"

[Run]
Filename: "{app}\jaqsy-mail.exe"; Description: "Open Jaqsy Mail"; Flags: nowait postinstall skipifsilent

[Code]
// The app registers its own per-user sign-in entry; remove it with the app so
// Windows does not keep a startup item that points at a deleted executable.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Jaqsy Mail');
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run', 'Jaqsy Mail');
  end;
end;
