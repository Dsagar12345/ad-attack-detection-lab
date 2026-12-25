@echo off
rem Starts the lab. The first time, Windows installs itself, which takes a while.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-lab.ps1" %*
