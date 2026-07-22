@echo off
title SEC Workstation Setup
echo [*] Running workstation setup...
cd /d %~dp0
python setup-workstation.py
echo.
echo [*] Done. Press any key to close.
pause
