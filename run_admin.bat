@echo off
setlocal
set "DIR=%~dp0"
set "PYW=%DIR%.venv\Scripts\pythonw.exe"
if not exist "%PYW%" set "PYW=%DIR%.venv\Scripts\python.exe"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%PYW%' -ArgumentList '\"%DIR%app.py\"' -WorkingDirectory '%DIR%' -Verb RunAs"
