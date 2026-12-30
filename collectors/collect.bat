@echo off
rem Right-click > Run as administrator. Extra options are passed on, e.g. collect.bat -Days 60 -Memory
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0collect.ps1" %*
pause
