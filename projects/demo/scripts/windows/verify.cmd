@echo off
setlocal
cd /d "%~dp0..\.."
if exist "bin\LC01_DualChip_Demo_v4.0.exe" (
  start "" "bin\LC01_DualChip_Demo_v4.0.exe" --verify
) else (
  python -m lc01_demo --verify
)
endlocal
