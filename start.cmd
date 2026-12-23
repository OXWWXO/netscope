@echo off
setlocal
cd /d "%~dp0"
echo NetScope / 1: Open offline demo   2: Run a single-target probe
choice /c 12 /n /m "Choose [1/2]: "
if errorlevel 2 goto live
start "" "%~dp0examples\demo.html"
exit /b
:live
where py >nul 2>nul
if errorlevel 1 goto fallback
py -3 "%~dp0netscope.py" interactive
goto end
:fallback
where python >nul 2>nul
if errorlevel 1 goto missing
python "%~dp0netscope.py" interactive
goto end
:missing
echo Python 3.9+ is required. The offline demo needs no Python.
:end
pause
