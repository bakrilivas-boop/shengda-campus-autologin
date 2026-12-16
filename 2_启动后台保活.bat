@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "PY=D:\Python\Python312\python.exe"
set "PYW=D:\Python\Python312\pythonw.exe"
if not exist "%PY%" set "PY=python"
if not exist "%PYW%" set "PYW=pythonw"

if not exist "%~dp0config.json" (
    echo [提示] 尚未检测到账号配置文件 config.json。
    echo 请先双击运行「1_配置账号.bat」完成学号与密码设置。
    echo.
    pause
    exit /b 1
)

start "" "%PYW%" "%~dp0srun_autologin.py" --daemon
timeout /t 1 /nobreak >nul
"%PY%" "%~dp0srun_autologin.py" --status
echo.
echo 后台保活已启动（无窗口静默运行）。如需关闭可运行「4_停止后台保活.bat」。
echo.
pause
