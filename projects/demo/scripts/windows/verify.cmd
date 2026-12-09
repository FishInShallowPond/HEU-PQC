@echo off
setlocal
cd /d "%~dp0..\.."
if exist "bin\LC01_DualChip_Demo_v3.3.exe" (
  start "" "bin\LC01_DualChip_Demo_v3.3.exe" --verify
) else (
  python -m lc01_demo --verify
)
endlocal
