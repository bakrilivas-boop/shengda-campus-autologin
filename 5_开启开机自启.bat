@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "PY=D:\Python\Python312\python.exe"
set "PYW=D:\Python\Python312\pythonw.exe"
if not exist "%PY%" set "PY=python"
if not exist "%PYW%" set "PYW=pythonw"
set "PWSH=D:\PowerShell\7\pwsh.exe"
if not exist "%PWSH%" set "PWSH=powershell"

set "SRUN_DIR=%~dp0"
set "SRUN_PYW=%PYW%"
set "SRUN_SCRIPT=%~dp0srun_autologin.py"
set "SRUN_LNK=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\升达校园网自动认证.lnk"

"%PWSH%" -NoProfile -Command "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut($env:SRUN_LNK); $s.TargetPath = $env:SRUN_PYW; $s.Arguments = ('\"' + $env:SRUN_SCRIPT + '\" --daemon'); $s.WorkingDirectory = $env:SRUN_DIR.TrimEnd('\'); $s.Description = '郑州升达校园网自动认证后台保活'; $s.Save(); Write-Host ('[OK] 已开启开机自启: ' + $env:SRUN_LNK)"

if not exist "%~dp0config.json" (
    echo [提示] 尚未检测到账号配置，请记得运行「1_配置账号.bat」填写学号与密码。
) else (
    start "" "%PYW%" "%~dp0srun_autologin.py" --daemon
    timeout /t 1 /nobreak >nul
    "%PY%" "%~dp0srun_autologin.py" --status
)
echo.
pause
