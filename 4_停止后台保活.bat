@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "PY=D:\Python\Python312\python.exe"
if not exist "%PY%" set "PY=python"

"%PY%" "%~dp0srun_autologin.py" --stop
if %errorlevel% neq 2 goto done

set "PWSH=D:\PowerShell\7\pwsh.exe"
if not exist "%PWSH%" set "PWSH=powershell"
"%PWSH%" -NoProfile -Command "$procs = Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.Name -like 'python*' -and $_.CommandLine -like '*srun_autologin.py*' -and $_.CommandLine -like '*--daemon*' }; if (-not $procs) { Write-Host '[提示] 当前没有正在运行的校园网后台保活进程。' } else { foreach ($p in $procs) { Stop-Process -Id $p.ProcessId -Force; Write-Host ('[OK] 已兜底停止旧版后台保活进程 (PID=' + $p.ProcessId + ')') } }"

:done
echo.
pause
