@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"

set "SRUN_DIR=%~dp0"
set "SRUN_LNK=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\升达校园网自动认证.lnk"

if exist "%~dp0srun_autologinw.exe" (
    set "SRUN_TARGET=%~dp0srun_autologinw.exe"
    set "SRUN_ARGS=--daemon"
    set "SRUN_CLI=%~dp0srun_autologin.exe"
    goto create_lnk
)

set "PY="
python -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
if not errorlevel 1 (
    for /f "delims=" %%I in ('python -c "import sys; print(sys.executable)"') do set "PY=%%I"
)
if not defined PY (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
    if not errorlevel 1 (
        for /f "delims=" %%I in ('py -3 -c "import sys; print(sys.executable)"') do set "PY=%%I"
    )
)
if not defined PY (
    echo [提示] 未检测到可用的 Python 3.10+ 环境。
    echo.
    echo 解决方式（二选一）：
    echo   1. 推荐：去 GitHub Releases 下载「免安装绿色版」压缩包解压即用
    echo      https://github.com/bakrilivas-boop/shengda-campus-autologin/releases/latest
    echo   2. 或安装 Python 3.10+（安装时务必勾选 Add python.exe to PATH）
    echo.
    pause
    exit /b 1
)
for %%P in ("%PY%") do set "PYW=%%~dpPpythonw.exe"
if not exist "%PYW%" set "PYW=%PY%"
set "SRUN_TARGET=%PYW%"
set "SRUN_CLI=%PY%"
set "SRUN_CLI_SCRIPT=%~dp0srun_autologin.py"
set "SRUN_ARGS="

:create_lnk
powershell -NoProfile -Command "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut($env:SRUN_LNK); $s.TargetPath = $env:SRUN_TARGET; $s.Arguments = if ($env:SRUN_ARGS) { $env:SRUN_ARGS } else { '\"' + $env:SRUN_CLI_SCRIPT + '\" --daemon' }; $s.WorkingDirectory = $env:SRUN_DIR.TrimEnd('\'); $s.Description = '郑州升达校园网自动认证后台保活'; $s.Save(); Write-Host ('[OK] 已开启开机自启: ' + $env:SRUN_LNK)"

if not exist "%~dp0config.json" (
    echo [提示] 尚未检测到账号配置，请记得运行「1_配置账号.bat」填写学号与密码。
    echo.
    pause
    exit /b 0
)

if exist "%~dp0srun_autologinw.exe" goto start_exe
start "" "%SRUN_TARGET%" "%SRUN_CLI_SCRIPT%" --daemon
"%SRUN_CLI%" "%SRUN_CLI_SCRIPT%" --wait-running 3
set "LAUNCH_OK=%errorlevel%"
"%SRUN_CLI%" "%SRUN_CLI_SCRIPT%" --status
goto check_launch

:start_exe
start "" "%~dp0srun_autologinw.exe" --daemon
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
