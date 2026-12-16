@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "PY=D:\Python\Python312\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" "%~dp0srun_autologin.py" --setup
echo.
pause
