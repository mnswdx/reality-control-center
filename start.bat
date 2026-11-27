@echo off
chcp 65001 > nul
title Reality Control Center
python "%~dp0app.py" %*
if errorlevel 1 pause
