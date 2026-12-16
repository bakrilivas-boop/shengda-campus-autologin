@echo off
chcp 65001 >nul
setlocal
set "SRUN_LNK=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\升达校园网自动认证.lnk"

if exist "%SRUN_LNK%" (
    del /f /q "%SRUN_LNK%"
    if exist "%SRUN_LNK%" (
        echo [失败] 无法删除开机自启快捷方式: %SRUN_LNK%
    ) else (
        echo [OK] 已关闭开机自启（已删除启动项快捷方式）。
    )
) else (
    echo [提示] 当前未开启开机自启，无需关闭。
)
echo 如需同时停止当前正在后台运行的保活进程，请运行「4_停止后台保活.bat」。
echo.
pause
