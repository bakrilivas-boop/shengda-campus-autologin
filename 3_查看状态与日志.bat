@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"

if exist "%~dp0srun_autologin.exe" goto status_exe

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
"%PY%" "%~dp0srun_autologin.py" --status
set "STATUS_RC=%errorlevel%"
echo.
echo ---------- 最近 20 条运行日志 ----------
"%PY%" "%~dp0srun_autologin.py" --tail-log 20
goto finish

:status_exe
"%~dp0srun_autologin.exe" --status
set "STATUS_RC=%errorlevel%"
echo.
echo ---------- 最近 20 条运行日志 ----------
"%~dp0srun_autologin.exe" --tail-log 20

:finish
echo ----------------------------------------
echo.
pause
exit /b %STATUS_RC%
