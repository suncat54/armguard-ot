@echo off
chcp 65001 >nul
setlocal
pushd "%~dp0"
set PYTHONUTF8=1
python -m armguard demo
set "demoExit=%errorlevel%"
echo.
if not "%demoExit%"=="0" echo Demo failed. Install Python 3.11+ and review the error above.
popd
pause
exit /b %demoExit%
