@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "PY=D:\Python\Python312\python.exe"
if not exist "%PY%" set "PY=python"

"%PY%" "%~dp0srun_autologin.py" --status
echo.
echo ---------- 最近 20 条运行日志 ----------
"%PY%" "%~dp0srun_autologin.py" --tail-log 20
echo ----------------------------------------
echo.
pause
