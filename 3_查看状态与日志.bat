@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"

call "%~dp0_common.bat"
if errorlevel 1 exit /b 1

if "%SRUN_MODE%"=="EXE" goto status_exe
"%SRUN_CLI%" "%~dp0srun_autologin.py" --status
set "STATUS_RC=%errorlevel%"
echo.
echo ---------- 最近 20 条运行日志 ----------
"%SRUN_CLI%" "%~dp0srun_autologin.py" --tail-log 20
goto finish

:status_exe
"%SRUN_CLI%" --status
set "STATUS_RC=%errorlevel%"
echo.
echo ---------- 最近 20 条运行日志 ----------
"%SRUN_CLI%" --tail-log 20

:finish
echo ----------------------------------------
echo.
pause
exit /b %STATUS_RC%
