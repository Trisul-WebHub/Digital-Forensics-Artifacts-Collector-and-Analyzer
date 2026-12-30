@echo off
rem Right-click > Run as administrator. Also captures RAM: needs free space larger than the RAM of this computer.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0collect.ps1" -Memory %*
pause
