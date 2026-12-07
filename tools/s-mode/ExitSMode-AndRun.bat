@echo off
rem ============================================================================
rem  JiYuKiller - Exit S Mode and Run  (launcher)
rem  用法：
rem     ExitSMode-AndRun.bat              解 S 模式（会重启）
rem     ExitSMode-AndRun.bat -DryRun      只看体检结果，不改系统
rem     ExitSMode-AndRun.bat -PostReboot  重启后验证并启动软件
rem     ExitSMode-AndRun.bat -Rollback    回滚策略
rem  说明：双击运行会自动请求管理员权限。
rem ============================================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "PS1=%~dp0ExitSMode-AndRun.ps1"
if not exist "%PS1%" (
    echo [X] Missing ExitSMode-AndRun.ps1 next to this .bat
    pause
    exit /b 2
)

rem ---- administrator check ----
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [i] Elevating to administrator ...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs -ErrorAction SilentlyContinue" >nul 2>&1
    if %errorlevel% neq 0 (
        echo [X] Elevation failed. Right-click this file and choose "Run as administrator".
        pause
    )
    exit /b
)

echo ============================================================
echo  JiYuKiller - Exit S Mode and Run
echo ============================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" %*
set "RC=%errorlevel%"

echo.
if "%RC%"=="0" (
    echo [OK] Finished.
) else (
    echo [X] Finished with exit code %RC% - see the log above.
)
echo.
echo Log files: %ProgramData%\JiYuKiller\logs
echo.
pause
exit /b %RC%
