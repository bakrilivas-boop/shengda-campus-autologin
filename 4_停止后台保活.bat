@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "SRUN_DIR=%~dp0"

call "%~dp0_common.bat"
if errorlevel 1 exit /b 1

if "%SRUN_MODE%"=="EXE" goto stop_exe
"%SRUN_CLI%" "%~dp0srun_autologin.py" --stop
set "STOP_RC=%errorlevel%"
if %STOP_RC% EQU 2 goto fallback_ps
goto done

:stop_exe
"%SRUN_CLI%" --stop
set "STOP_RC=%errorlevel%"
if %STOP_RC% EQU 2 goto fallback_ps
goto done

:fallback_ps
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; $dir=[System.IO.Path]::GetFullPath($env:SRUN_DIR).TrimEnd('\','/'); $pyScript=[System.IO.Path]::Combine($dir,'srun_autologin.py'); $exePath=[System.IO.Path]::Combine($dir,'srun_autologinw.exe'); $procs=Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and ( ($_.Name -and $_.Name.StartsWith('python',[StringComparison]::OrdinalIgnoreCase) -and $_.CommandLine -and $_.CommandLine.IndexOf($pyScript,[StringComparison]::OrdinalIgnoreCase) -ge 0 -and $_.CommandLine.IndexOf('--daemon',[StringComparison]::OrdinalIgnoreCase) -ge 0) -or ($_.ExecutablePath -and [string]::Equals($_.ExecutablePath,$exePath,[StringComparison]::OrdinalIgnoreCase)) ) }; if (-not $procs) { Write-Host '[提示] 当前目录下没有正在运行的校园网后台保活进程。' } else { foreach ($p in $procs) { Stop-Process -Id $p.ProcessId -Force; Write-Host ('[OK] 已兜底停止本目录后台保活进程 (PID=' + $p.ProcessId + ')') } }"
set "STOP_RC=%errorlevel%"

:done
echo.
pause
exit /b %STOP_RC%
