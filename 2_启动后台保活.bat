@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"

if not exist "%~dp0config.json" (
    echo [提示] 尚未检测到账号配置文件 config.json。
    echo 请先双击运行「1_配置账号.bat」完成学号与密码设置。
    echo.
    pause
    exit /b 1
)

if exist "%~dp0srun_autologinw.exe" goto start_exe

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

start "" "%PYW%" "%~dp0srun_autologin.py" --daemon
"%PY%" "%~dp0srun_autologin.py" --wait-running 3
set "LAUNCH_OK=%errorlevel%"
"%PY%" "%~dp0srun_autologin.py" --status
goto check_launch

:start_exe
start "" "%~dp0srun_autologinw.exe" --daemon
"%~dp0srun_autologin.exe" --wait-running 3
set "LAUNCH_OK=%errorlevel%"
"%~dp0srun_autologin.exe" --status

:check_launch
echo.
if "%LAUNCH_OK%"=="0" (
    echo [OK] 后台保活已启动（无窗口静默运行）。如需关闭可运行「4_停止后台保活.bat」。
    echo.
    pause
    exit /b 0
)
echo [失败] 后台保活未能成功启动，请检查上方配置状态或运行「3_查看状态与日志.bat」排查原因。
echo.
pause
exit /b 1
