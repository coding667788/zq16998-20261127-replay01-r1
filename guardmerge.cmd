@echo off
REM Windows launcher for the offline guardmerge JSON CLI.
setlocal
python "%~dp0guardmerge_cli.py" %*
exit /b %ERRORLEVEL%
