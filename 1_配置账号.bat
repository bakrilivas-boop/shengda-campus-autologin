@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"

call "%~dp0_common.bat"
if errorlevel 1 exit /b 1

if "%SRUN_MODE%"=="EXE" goto run_exe
"%SRUN_CLI%" "%~dp0srun_autologin.py" --setup
set "SETUP_RC=%errorlevel%"
goto finish

:run_exe
"%SRUN_CLI%" --setup
set "SETUP_RC=%errorlevel%"

:finish
echo.
pause
exit /b %SETUP_RC%
