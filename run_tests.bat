@echo off
cd /d "%~dp0"
python -m pytest -v
if errorlevel 1 python -m unittest discover -s tests -v
pause
