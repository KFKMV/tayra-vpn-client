; Установщик Tayra VPN для Windows (docs/08-windows-architecture.md, «Установщик»): Inno Setup 6, один .exe, без
; msiexec и других системных утилит (правило LOLBAS, VPN-system docs/16, «3. Windows»). Ставит интерфейс (Tayra.exe с
; файлами Flutter) и службу tayra-service.exe в C:\Program Files\Tayra; службу регистрирует и запускает сам
; tayra-service.exe (команды install и start — те же настройки SCM, что проверяет TestInstallConfig; источник журнала
; событий «Tayra VPN»). Драйвер Wintun отдельным файлом не ставится: wintun.dll встроен в tayra-service.exe (sing-tun,
; загрузка из памяти).
;
; Сборка (CI windows.yml, только тег win-v* и ручной запуск):
;   ISCC.exe /DAppVersion=1.2.3 /DAppBuild=45 /DSourceDir=<папка Release> /DIconFile=<app_icon.ico>
;            /DOutputDir=<папка> /DOutputName=tayra-setup-1.2.3-45-unsigned /DSigned=0 app\windows\installer\tayra.iss
; С подписью (/DSigned=1) — ещё /Stayra=<команда подписи> $f: ISCC подписывает ею установщик и программу удаления.
; Значений по умолчанию нет: без любого из параметров — ошибка компиляции.
;
; Установка поверх (обновление, в том числе тихое от службы с /TAYRAUPDATE): служба останавливается до замены файлов
; (VPN не отключается: kill switch держит, пока службы нет), настройки службы пишутся заново, данные в
; C:\ProgramData\Tayra (устройство, владелец, ключи, настройки) остаются; служба запускается снова. Более старая сборка
; поверх новой не ставится.
;
; Удаление: служба останавливается и удаляется вместе со своим kill switch (WFP) и источником журнала событий —
; интернет не остаётся закрытым; записи «Запускать Tayra при входе в Windows» убираются у всех пользователей; данные
; ProgramData\Tayra — по выбору (по умолчанию удаляются; тихое удаление с /KEEPDATA их оставляет). Не удалось снять
; службу или kill switch — tayra-service.exe остаётся в папке программы, чтобы администратор повторил
; «tayra-service.exe uninstall».

#ifndef AppVersion
  #error AppVersion is required (/DAppVersion=1.2.3 from app/pubspec.yaml)
#endif
#ifndef AppBuild
  #error AppBuild is required (/DAppBuild=45, the +N of app/pubspec.yaml)
#endif
#ifndef SourceDir
  #error SourceDir is required (/DSourceDir=<flutter build windows Release folder with tayra-service.exe>)
#endif
#ifndef IconFile
  #error IconFile is required (/DIconFile=app/windows/runner/resources/app_icon.ico)
#endif
#ifndef OutputDir
  #error OutputDir is required
#endif
#ifndef OutputName
  #error OutputName is required (tayra-setup-<version>-<build>[-unsigned])
#endif
#ifndef Signed
  #error Signed is required (/DSigned=1 with the signing tool, /DSigned=0 for an unsigned build)
#endif

[Setup]
; Постоянный идентификатор установки: по нему Windows находит прежнюю версию при установке поверх. Не менять.
AppId={{4436D9B0-9D11-4F02-8379-170791E08E0C}
AppName=Tayra VPN
AppVersion={#AppVersion}
AppVerName=Tayra VPN {#AppVersion}
AppPublisher=Tayra Digital LLP
AppPublisherURL=https://tayravpn.com
AppSupportURL=https://tayravpn.com
AppCopyright=© 2026 Tayra Digital LLP
VersionInfoVersion={#AppVersion}.{#AppBuild}
VersionInfoCompany=Tayra Digital LLP
VersionInfoDescription=Tayra VPN Setup
VersionInfoProductName=Tayra VPN
; Только Program Files: служба отказывается работать из папки, куда пишет обычный пользователь (install.go).
DefaultDirName={commonpf64}\Tayra
DisableDirPage=yes
DisableProgramGroupPage=yes
DefaultGroupName=Tayra VPN
; Права администратора — только установщику (UAC один раз); интерфейс Tayra.exe работает без них (asInvoker).
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 22H2 (сборка 19045) и новее (docs/08, «Решения владельца»).
MinVersion=10.0.19045
OutputDir={#OutputDir}
OutputBaseFilename={#OutputName}
SetupIconFile={#IconFile}
UninstallDisplayIcon={app}\Tayra.exe
UninstallDisplayName=Tayra VPN
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ShowLanguageDialog=auto
; Открытые Tayra.exe пользователей держат файлы: Restart Manager закрывает их (и в тихой установке обновления) и не
; перезапускает — интерфейс пользователь откроет сам.
CloseApplications=force
RestartApplications=no
SetupLogging=yes
#if Signed == "1"
SignTool=tayra
SignedUninstaller=yes
#endif

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
ru.DesktopIcon=Значок на рабочем столе
en.DesktopIcon=Desktop shortcut
ru.LaunchTayra=Запустить Tayra VPN
en.LaunchTayra=Launch Tayra VPN
ru.NewerInstalled=Уже установлена более новая версия Tayra VPN (сборка %1). Эта установка — сборка %2, поэтому она не ставится. Скачайте новую версию с сайта Tayra.
en.NewerInstalled=A newer Tayra VPN is already installed (build %1). This setup is build %2, so it is not installed. Download the new version from the Tayra website.
ru.StopFailed=Не удалось остановить службу Tayra VPN, поэтому файлы не заменены (код %1). Перезагрузите компьютер и запустите установку снова.
en.StopFailed=The Tayra VPN service could not be stopped, so no files were replaced (code %1). Restart the computer and run the setup again.
ru.ServiceFailed=Tayra VPN установлена, но служба VPN не запустилась (шаг «%1», код %2). Подробности — в журнале событий Windows («Приложение», источник «Tayra VPN»). Перезагрузите компьютер; если не поможет — напишите в поддержку.
en.ServiceFailed=Tayra VPN is installed, but the VPN service did not start (step "%1", code %2). See the Windows event log ("Application", source "Tayra VPN"). Restart the computer; if that does not help, contact support.
ru.UninstallServiceFailed=Не удалось удалить службу Tayra VPN и снять её блокировку интернета (код %1). Файл tayra-service.exe оставлен в папке программы: откройте терминал от имени администратора и выполните «tayra-service.exe uninstall» в этой папке, затем удалите её. После перезагрузки блокировки интернета не будет.
en.UninstallServiceFailed=The Tayra VPN service and its internet block could not be removed (code %1). tayra-service.exe is left in the program folder: open a terminal as administrator, run "tayra-service.exe uninstall" in that folder, then delete it. After a restart there is no internet block.
ru.RemoveDataPrompt=Удалить данные Tayra VPN на этом компьютере?%n%nЭто устройство в Вашем аккаунте, ключи VPN, сохранённые настройки службы и её журнал (папка C:\ProgramData\Tayra). Они защищены Windows (DPAPI) и без Tayra никому не нужны.%n%n«Да» — удалить (рекомендуется). «Нет» — оставить: если поставите Tayra снова, вход и устройство сохранятся.
en.RemoveDataPrompt=Remove the Tayra VPN data on this computer?%n%nThis is the device in your account, the VPN keys, the saved service settings and its log (the C:\ProgramData\Tayra folder). They are protected by Windows (DPAPI) and useless without Tayra.%n%n"Yes" removes them (recommended). "No" keeps them: if you install Tayra again, the sign-in and the device stay.
ru.RemoveDataFailed=Данные Tayra VPN удалены не полностью (код %1). Папку C:\ProgramData\Tayra может удалить администратор компьютера.
en.RemoveDataFailed=The Tayra VPN data were not removed completely (code %1). An administrator of this computer can delete the C:\ProgramData\Tayra folder.

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopIcon}"; Flags: unchecked

[Files]
; tayra-service.exe удаляет не программа удаления, а код ниже — только когда служба и её kill switch сняты.
Source: "{#SourceDir}\tayra-service.exe"; DestDir: "{app}"; Flags: ignoreversion uninsneveruninstall
Source: "{#SourceDir}\*"; Excludes: "tayra-service.exe"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
; AppUserModelID — для уведомлений Windows от приложения без пакета (в плане; docs/08, «Трей, автозапуск и уведомления»).
Name: "{commonprograms}\Tayra VPN"; Filename: "{app}\Tayra.exe"; AppUserModelID: "TayraDigital.TayraVPN"
Name: "{commondesktop}\Tayra VPN"; Filename: "{app}\Tayra.exe"; Tasks: desktopicon

[Registry]
; Номер сборки установленной версии: установщик старше её не ставится (InitializeSetup).
Root: HKLM; Subkey: "Software\Tayra VPN"; ValueType: dword; ValueName: "Build"; ValueData: "{#AppBuild}"; Flags: uninsdeletekey

[Run]
Filename: "{app}\Tayra.exe"; Description: "{cm:LaunchTayra}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
var
  ServiceStep: String;
  ServiceCode: Integer;
  ServiceRemoved: Boolean;

{ Параметр командной строки /NAME (без значения), без учёта регистра. }
function HasParam(const Name: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/' + Name) = 0 then
      Result := True;
end;

{ Своя команда tayra-service.exe (не системная утилита): результат — код выхода, её вывод (stdout и stderr) — строками
  журнала установки (ExecAndCaptureOutput, Inno Setup 6.3 и новее). }
function RunService(const Exe, Command: String; var Code: Integer): Boolean;
var
  Output: TExecOutput;
  I: Integer;
begin
  Log('tayra-service.exe ' + Command + ' (' + Exe + ')');
  Result := ExecAndCaptureOutput(Exe, Command, '', SW_HIDE, ewWaitUntilTerminated, Code, Output);
  for I := 0 to GetArrayLength(Output.StdOut) - 1 do
    Log('  ' + Output.StdOut[I]);
  for I := 0 to GetArrayLength(Output.StdErr) - 1 do
    Log('  stderr: ' + Output.StdErr[I]);
  Result := Result and (Code = 0);
  if not Result then
    Log('tayra-service.exe ' + Command + ' failed, code ' + IntToStr(Code));
end;

function InstalledBuild(): Integer;
var
  Value: Cardinal;
begin
  if RegQueryDWordValue(HKLM, 'Software\Tayra VPN', 'Build', Value) then
    Result := Value
  else
    Result := 0;
end;

function InitializeSetup(): Boolean;
var
  Installed: Integer;
begin
  Result := True;
  Installed := InstalledBuild();
  if HasParam('TAYRAUPDATE') then
    Log('started by the Tayra VPN service updater (/TAYRAUPDATE)');
  Log('installed build ' + IntToStr(Installed) + ', this setup build {#AppBuild}');
  if Installed > {#AppBuild} then
  begin
    SuppressibleMsgBox(FmtMessage(CustomMessage('NewerInstalled'), [IntToStr(Installed), '{#AppBuild}']), mbError, MB_OK, IDOK);
    Result := False;
  end;
end;

{ Перед заменой файлов: служба (если есть) останавливается командой новой сборки из временной папки. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Result := '';
  ExtractTemporaryFile('tayra-service.exe');
  if not RunService(ExpandConstant('{tmp}\tayra-service.exe'), 'stop', Code) then
    Result := FmtMessage(CustomMessage('StopFailed'), [IntToStr(Code)]);
end;

{ После файлов: служба регистрируется (или её настройки пишутся заново) и запускается. Сбой — сообщение и свой код
  выхода установщика (GetCustomSetupExitCode), а не тихий успех. }
procedure CurStepChanged(CurStep: TSetupStep);
var
  Exe: String;
begin
  if CurStep <> ssPostInstall then
    exit;
  Exe := ExpandConstant('{app}\tayra-service.exe');
  ServiceStep := 'install';
  if RunService(Exe, 'install', ServiceCode) then
  begin
    ServiceStep := 'start';
    if RunService(Exe, 'start', ServiceCode) then
    begin
      ServiceStep := '';
      exit;
    end;
  end;
  SuppressibleMsgBox(FmtMessage(CustomMessage('ServiceFailed'), [ServiceStep, IntToStr(ServiceCode)]), mbError, MB_OK, IDOK);
end;

{ Коды выхода установщика сверх кодов Inno Setup: 10 — служба не зарегистрировалась, 11 — не запустилась. }
function GetCustomSetupExitCode(): Integer;
begin
  Result := 0;
  if ServiceStep = 'install' then
    Result := 10
  else if ServiceStep = 'start' then
    Result := 11;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Exe: String;
  Code: Integer;
  RemoveData: Boolean;
begin
  Exe := ExpandConstant('{app}\tayra-service.exe');
  if CurUninstallStep = usUninstall then
  begin
    { Служба, kill switch и источник событий — до удаления файлов. Не вышло — exe остаётся для повтора. }
    ServiceRemoved := RunService(Exe, 'uninstall', Code);
    if not ServiceRemoved then
    begin
      SuppressibleMsgBox(FmtMessage(CustomMessage('UninstallServiceFailed'), [IntToStr(Code)]), mbError, MB_OK, IDOK);
      exit;
    end;
    { Записи автозапуска всех пользователей: сбой отдельного профиля — строка журнала, не отказ. }
    if not RunService(Exe, 'remove-autostart', Code) then
      Log('autostart entries are not removed completely, code ' + IntToStr(Code));
    { Данные службы: по умолчанию удаляются; /KEEPDATA — оставить без вопроса. }
    if HasParam('KEEPDATA') then
      RemoveData := False
    else
      RemoveData := SuppressibleMsgBox(CustomMessage('RemoveDataPrompt'), mbConfirmation, MB_YESNO, IDYES) = IDYES;
    if RemoveData then
    begin
      if not RunService(Exe, 'remove-data', Code) then
        SuppressibleMsgBox(FmtMessage(CustomMessage('RemoveDataFailed'), [IntToStr(Code)]), mbError, MB_OK, IDOK);
    end
    else
      Log('the service data in C:\ProgramData\Tayra are kept (the user chose so or /KEEPDATA)');
  end;
  if (CurUninstallStep = usPostUninstall) and ServiceRemoved then
  begin
    if not DeleteFile(Exe) then
      Log('tayra-service.exe is not deleted: an administrator can delete the program folder');
    RemoveDir(ExpandConstant('{app}'));
  end;
end;
