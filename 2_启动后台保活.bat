@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"

if not exist "%~dp0config.json" (
    echo [提示] 尚未检测到账号配置文件 config.json。
    echo 请先双击运行「1_配置账号.bat」完成学号与密码设置。
    echo.
    pause
    exit /b 1
)

call "%~dp0_common.bat"
if errorlevel 1 exit /b 1

if "%SRUN_MODE%"=="EXE" goto start_exe
start "" "%SRUN_GUI%" "%~dp0srun_autologin.py" --daemon
"%SRUN_CLI%" "%~dp0srun_autologin.py" --wait-running 3
set "LAUNCH_OK=%errorlevel%"
"%SRUN_CLI%" "%~dp0srun_autologin.py" --status
goto check_launch

:start_exe
start "" "%SRUN_GUI%" --daemon
"%SRUN_CLI%" --wait-running 3
set "LAUNCH_OK=%errorlevel%"
"%SRUN_CLI%" --status

:check_launch
echo.
if "%LAUNCH_OK%"=="0" (
    echo [OK] 后台保活已启动（无窗口静默运行）。如需关闭可运行「4_停止后台保活.bat」。
    echo.
    pause
    exit /b 0
)
echo [失败] 后台保活未能成功启动，请检查上方配置状态或运行「3_查看状态与日志.bat」排查原因。
echo.
pause
exit /b 1
