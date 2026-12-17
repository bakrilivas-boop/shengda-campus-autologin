@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"

set "SRUN_DIR=%~dp0"
set "SRUN_STARTUP_DIR=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"

call "%~dp0_common.bat"
if errorlevel 1 exit /b 1

set "SRUN_TARGET=%SRUN_GUI%"
if "%SRUN_MODE%"=="EXE" (
    set "SRUN_ARGS=--daemon"
) else (
    set "SRUN_CLI_SCRIPT=%~dp0srun_autologin.py"
    set "SRUN_ARGS="
)

powershell -NoProfile -Command "$ErrorActionPreference='Stop'; try { $norm=[System.IO.Path]::GetFullPath($env:SRUN_DIR).TrimEnd('\','/'); $id6=[System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($norm.ToLowerInvariant()))).Replace('-','').ToLowerInvariant().Substring(0,6); $lnk=if ($env:SRUN_LNK) { $env:SRUN_LNK } else { [System.IO.Path]::Combine($env:SRUN_STARTUP_DIR, ('升达校园网自动认证_' + $id6 + '.lnk')) }; $parent=[System.IO.Path]::GetDirectoryName($lnk); if (-not (Test-Path -LiteralPath $parent)) { throw ('启动目录不存在: ' + $parent) }; $ws=New-Object -ComObject WScript.Shell; $expectedArgs=if ($env:SRUN_ARGS) { $env:SRUN_ARGS } else { '\"' + $env:SRUN_CLI_SCRIPT + '\" --daemon' }; $s=$ws.CreateShortcut($lnk); $s.TargetPath=$env:SRUN_TARGET; $s.Arguments=$expectedArgs; $s.WorkingDirectory=$norm; $s.Description='郑州升达校园网自动认证后台保活'; $s.Save(); if (-not (Test-Path -LiteralPath $lnk)) { throw ('快捷方式保存后未找到文件: ' + $lnk) }; $v=$ws.CreateShortcut($lnk); if (-not [string]::Equals($v.TargetPath,$env:SRUN_TARGET,[StringComparison]::OrdinalIgnoreCase) -or $v.Arguments -ne $expectedArgs) { throw '快捷方式读回校验不一致' }; $legacy=[System.IO.Path]::Combine($env:SRUN_STARTUP_DIR,'升达校园网自动认证.lnk'); if ((Test-Path -LiteralPath $legacy) -and -not [string]::Equals($legacy,$lnk,[StringComparison]::OrdinalIgnoreCase)) { $lv=$ws.CreateShortcut($legacy); if ([string]::Equals(($lv.WorkingDirectory).TrimEnd('\','/'),$norm,[StringComparison]::OrdinalIgnoreCase)) { Remove-Item -LiteralPath $legacy -Force } }; Write-Host ('[OK] 已开启并验证开机自启: ' + $lnk) } catch { Write-Error $_; exit 1 }"
if errorlevel 1 (
    echo [失败] 开机自启快捷方式创建或校验失败。
    echo.
    pause
    exit /b 1
)

if not exist "%~dp0config.json" (
    echo [提示] 尚未检测到账号配置，请记得运行「1_配置账号.bat」填写学号与密码。
    echo.
    pause
    exit /b 0
)

if "%SRUN_MODE%"=="EXE" goto start_exe
start "" "%SRUN_GUI%" "%SRUN_CLI_SCRIPT%" --daemon
"%SRUN_CLI%" "%SRUN_CLI_SCRIPT%" --wait-running 3
set "LAUNCH_OK=%errorlevel%"
"%SRUN_CLI%" "%SRUN_CLI_SCRIPT%" --status
goto check_launch

:start_exe
start "" "%SRUN_GUI%" --daemon
"%SRUN_CLI%" --wait-running 3
set "LAUNCH_OK=%errorlevel%"
"%SRUN_CLI%" --status

:check_launch
echo.
if "%LAUNCH_OK%"=="0" (
    echo [OK] 后台保活已启动并已开启开机自启。
    echo.
    pause
    exit /b 0
)
echo [失败] 开机自启已创建，但本次立即启动后台保活未能成功，请检查上方配置状态。
echo.
pause
exit /b 1
