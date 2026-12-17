; govpn 桌面端 Inno Setup 安装包脚本模板（本期未签名）。
; 用法：用 Inno Setup 6 打开本脚本并编译；编译前把四个二进制放在对应 SourceDir。
;   - govpn-desktop.exe : Wails v3 GUI 壳（普通权限）
;   - govpn-ui.exe      : 提权后端默认二进制（GUI 子系统，ShellExecuteW runas 拉起时无控制台闪烁）
;   - govpn.exe         : 提权后端回退 / CLI 调试（CUI 子系统，提权时会闪控制台）
;   - wintun.dll        : Windows TUN 驱动
; 注意：
;   1) 快捷方式不默认请求管理员（Icons 段没有 runas 标志）；提权在运行时触发 UAC。
;   2) 安装包本身需要管理员权限以写入 Program Files，这是安装器权限，不是快捷方式权限。
;   3) 未签名安装包会触发 SmartScreen「更多信息 -> 仍要运行」，属预期行为。
;   4) AppId / MyAppVersion 为占位值，正式发布前请替换。

#define MyAppName "govpn 桌面端"
#define MyAppVersion "0.0.0"
#define MyAppPublisher "govpn"
#define MyAppExeName "govpn-desktop.exe"
#define BackendExeName "govpn.exe"
#define GuiBackendExeName "govpn-ui.exe"
#define WintunDllName "wintun.dll"
#define DistDir "..\dist"
; 壳在 desktop/ 下构建，提权后端与 wintun.dll 在主 module 根目录。
#define ShellSourceDir "."
#define BackendSourceDir ".."
#define MyAppId "{{2F3E9A54-6C1B-4D80-9E2A-7B5D0C1F4A63}"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
OutputDir={#DistDir}
OutputBaseFilename=govpn-desktop-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
UninstallDisplayIcon={app}\{#MyAppExeName}
; SetupIconFile={#ShellSourceDir}\icon.ico  ; 图标由发布流程提供后再取消注释

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
; 默认创建桌面快捷方式（无 unchecked 标志）。
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#ShellSourceDir}\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BackendSourceDir}\{#BackendExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BackendSourceDir}\{#GuiBackendExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BackendSourceDir}\{#WintunDllName}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
; 无 Flags: runas —— 快捷方式以普通权限启动壳，提权在运行时由 GUI 触发。
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
