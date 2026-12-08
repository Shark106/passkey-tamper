@echo off
REM Builds Crux.exe from src\ into D:\Crux\Crux.exe
call "%~dp0src\build.bat"
exit /b %errorlevel%
