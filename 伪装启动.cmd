@echo off
rem ==========================================================================
rem  coco-ww stealth launcher (ASCII only: cmd parses this file with the
rem  console code page, run.ps1 carries the Chinese output)
rem
rem      stealth launcher                  double click, elevates itself
rem      ... -Yes                          start even if a surface is exposed
rem      ... -SkipCheck                    skip the pre-flight check
rem      ... -NoLaunch                     build + check only
rem      ... -Force                        rebuild the shadow runtime
rem      ... -Restore                      remove the shadow runtime
rem
rem  Must run elevated: the game runs elevated, so input injection needs it.
rem  Original launcher stays untouched (see the other .bat in this folder).
rem ==========================================================================
chcp 65001 >nul
setlocal
fltmc >nul 2>&1
if errorlevel 1 (
    set "STEALTH_SELF=%~f0"
    set "STEALTH_ARGS=%*"
    rem Keep the elevated console visible: the pre-flight check may need an answer.
    powershell -NoProfile -Command "$a=$env:STEALTH_ARGS; if ($a) { Start-Process -FilePath $env:STEALTH_SELF -Verb RunAs -ArgumentList $a } else { Start-Process -FilePath $env:STEALTH_SELF -Verb RunAs }"
    exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stealth\run.ps1" %*
set "RC=%ERRORLEVEL%"

echo.
if not "%RC%"=="0" echo [exit code %RC%]
if not "%~1"=="-NoLaunch" pause
exit /b %RC%
