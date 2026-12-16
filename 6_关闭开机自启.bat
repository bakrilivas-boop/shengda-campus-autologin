@echo off
chcp 65001 >nul
setlocal
set "SRUN_DIR=%~dp0"
set "SRUN_STARTUP_DIR=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"

powershell -NoProfile -Command "$ErrorActionPreference='Stop'; try { $norm=[System.IO.Path]::GetFullPath($env:SRUN_DIR).TrimEnd('\','/'); $id6=[System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($norm.ToLowerInvariant()))).Replace('-','').ToLowerInvariant().Substring(0,6); $lnk=[System.IO.Path]::Combine($env:SRUN_STARTUP_DIR, ('升达校园网自动认证_' + $id6 + '.lnk')); $removed=$false; if (Test-Path -LiteralPath $lnk) { Remove-Item -LiteralPath $lnk -Force; if (Test-Path -LiteralPath $lnk) { throw ('无法删除快捷方式: ' + $lnk) }; $removed=$true; Write-Host ('[OK] 已关闭本目录开机自启: ' + $lnk) }; $legacy=[System.IO.Path]::Combine($env:SRUN_STARTUP_DIR,'升达校园网自动认证.lnk'); if (Test-Path -LiteralPath $legacy) { $ws=New-Object -ComObject WScript.Shell; $lv=$ws.CreateShortcut($legacy); if ([string]::Equals(($lv.WorkingDirectory).TrimEnd('\','/'),$norm,[StringComparison]::OrdinalIgnoreCase)) { Remove-Item -LiteralPath $legacy -Force; if (Test-Path -LiteralPath $legacy) { throw ('无法删除旧版快捷方式: ' + $legacy) }; $removed=$true; Write-Host ('[OK] 已移除本目录旧版开机自启: ' + $legacy) } }; if (-not $removed) { Write-Host '[提示] 当前目录未开启开机自启，无需关闭。' } } catch { Write-Error $_; exit 1 }"
set "DISABLE_RC=%errorlevel%"
echo 如需同时停止当前正在后台运行的保活进程，请运行「4_停止后台保活.bat」。
echo.
pause
exit /b %DISABLE_RC%
