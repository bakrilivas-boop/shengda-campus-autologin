@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "SRUN_DIR=%~dp0"

if exist "%~dp0srun_autologin.exe" (
    "%~dp0srun_autologin.exe" --stop
    if errorlevel 2 goto fallback_ps
    goto done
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
"%PY%" "%~dp0srun_autologin.py" --stop
if errorlevel 2 goto fallback_ps
goto done

:fallback_ps
powershell -NoProfile -Command "$dir = $env:SRUN_DIR.TrimEnd('\') + '\'; $pyScript = $dir + 'srun_autologin.py'; $exePath = $dir + 'srun_autologinw.exe'; $procs = Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and (($_.Name -like 'python*' -and $_.CommandLine -like ('*' + $pyScript + '*') -and $_.CommandLine -like '*--daemon*') -or ($_.ExecutablePath -eq $exePath)) }; if (-not $procs) { Write-Host '[提示] 当前目录下没有正在运行的校园网后台保活进程。' } else { foreach ($p in $procs) { Stop-Process -Id $p.ProcessId -Force; Write-Host ('[OK] 已兜底停止本目录后台保活进程 (PID=' + $p.ProcessId + ')') } }"

:done
echo.
pause
