@echo off
rem Starts netpqc, setting it up first if needed (Windows). See README "Quick start".
rem   netpqc.cmd                 start the dashboard
rem   netpqc.cmd scan ...        any netpqc command
rem   netpqc.cmd setup --extras snmp,postgres
where py >nul 2>nul
if errorlevel 1 goto trypython
py -3 "%~dp0bootstrap.py" %*
exit /b %errorlevel%
:trypython
where python >nul 2>nul
if errorlevel 1 goto nopython
python "%~dp0bootstrap.py" %*
exit /b %errorlevel%
:nopython
echo netpqc needs Python 3.11, 3.12 or 3.13, and none was found.
echo Install one with: winget install Python.Python.3.12
echo Then run netpqc.cmd again.
exit /b 1
