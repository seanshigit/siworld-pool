@echo off
setlocal
where py.exe >nul 2>nul
if not errorlevel 1 (
    py.exe -3 -B "%~dp0launch.py" %*
    exit /b
)
python.exe -B "%~dp0launch.py" %*
exit /b
