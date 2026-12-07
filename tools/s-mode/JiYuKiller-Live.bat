@echo off
chcp 936 >nul
title JiYuKiller Live - no exe, no reboot
setlocal
set "PS1=%~dp0JiYuKiller-Live.ps1"
if not exist "%PS1%" (
  echo [ERR] JiYuKiller-Live.ps1 not found next to this .bat
  pause & exit /b 2
)

rem ---- 1) need admin? elevate silently ----
net session >nul 2>&1
if errorlevel 1 (
  echo [*] Requesting administrator...
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
  exit /b
)

rem ---- 2) run the live tool (GUI by default) ----
powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "& { ='1'; & '%PS1%' %* }"
set RC=%ERRORLEVEL%

if not "%RC%"=="0" (
  echo.
  echo [i] exit code = %RC%
  echo     2 = parameter error / 3 = PowerShell is in ConstrainedLanguage ^(S mode^)
  echo     Try: powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -Action env
  echo.
  pause
)
exit /b %RC%