@echo off
rem 公共环境解析器：供各快捷批处理复用，统一识别免安装绿色版或 Python 3.10+ 运行环境

set "SRUN_MODE="
set "SRUN_CLI="
set "SRUN_GUI="
set "SRUN_PY="

if exist "%~dp0srun_autologin.exe" (
    set "SRUN_MODE=EXE"
    set "SRUN_CLI=%~dp0srun_autologin.exe"
    if exist "%~dp0srun_autologinw.exe" (
        set "SRUN_GUI=%~dp0srun_autologinw.exe"
    ) else (
        set "SRUN_GUI=%~dp0srun_autologin.exe"
    )
    exit /b 0
)

python -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
if not errorlevel 1 (
    for /f "delims=" %%I in ('python -c "import sys; print(sys.executable)"') do set "SRUN_PY=%%I"
)
if not defined SRUN_PY (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
    if not errorlevel 1 (
        for /f "delims=" %%I in ('py -3 -c "import sys; print(sys.executable)"') do set "SRUN_PY=%%I"
    )
)
if not defined SRUN_PY (
    echo [提示] 未检测到免安装 EXE 或可用的 Python 3.10+ 环境。
    echo.
    echo 解决方式（二选一）：
    echo   1. 推荐：去 GitHub Releases 下载「免安装绿色版」压缩包解压即用
    echo      https://github.com/bakrilivas-boop/shengda-campus-autologin/releases/latest
    echo   2. 或安装 Python 3.10+（安装时务必勾选 Add python.exe to PATH）
    echo.
    pause
    exit /b 1
)

set "SRUN_MODE=PY"
set "SRUN_CLI=%SRUN_PY%"
for %%P in ("%SRUN_PY%") do set "SRUN_GUI=%%~dpPpythonw.exe"
if not exist "%SRUN_GUI%" set "SRUN_GUI=%SRUN_PY%"
exit /b 0
