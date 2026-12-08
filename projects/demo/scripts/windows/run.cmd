@echo off
setlocal
cd /d "%~dp0..\.."
python -B -m lc01_demo %*
if errorlevel 1 pause
endlocal
