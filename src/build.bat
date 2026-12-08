@echo off
setlocal EnableDelayedExpansion

cd /d "%~dp0"

if not defined VSCMD_VER (
    set "VCVARS="

    set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
    if not exist "!VSWHERE!" set "VSWHERE=%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe"
    if exist "!VSWHERE!" (
        for /f "usebackq tokens=*" %%i in (`"!VSWHERE!" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSINSTALL=%%i"
        if defined VSINSTALL set "VCVARS=!VSINSTALL!\VC\Auxiliary\Build\vcvarsall.bat"
    )

    if not exist "!VCVARS!" if exist "%ProgramFiles%\Microsoft Visual Studio" (
        for /f "delims=" %%v in ('dir /s /b "%ProgramFiles%\Microsoft Visual Studio\vcvarsall.bat" 2^>nul') do if not defined VCVARS set "VCVARS=%%v"
    )
    if not exist "!VCVARS!" if not "%ProgramFiles(x86)%"=="" if exist "%ProgramFiles(x86)%\Microsoft Visual Studio" (
        for /f "delims=" %%v in ('dir /s /b "%ProgramFiles(x86)%\Microsoft Visual Studio\vcvarsall.bat" 2^>nul') do if not defined VCVARS set "VCVARS=%%v"
    )

    if not exist "!VCVARS!" (
        echo [-] Could not find vcvarsall.bat. Run from a Developer Command Prompt or install Visual Studio C++ tools.
        exit /b 1
    )

    call "!VCVARS!" x64
    if errorlevel 1 exit /b 1
)

ml64 /nologo /c chkstk_x64.asm
if errorlevel 1 exit /b 1

if not exist "%~dp0..\bin" mkdir "%~dp0..\bin"

cl /nologo /std:c++20 /O1 /Os /Zc:inline /Zc:threadSafeInit- /Oi /Oy /GS- /GR- /Gw /fp:fast /EHs-c- /Zc:throwingNew- /Zc:externC- /Zc:strictStrings- /Zc:alignedNew- /Zc:__cplusplus /MT /utf-8 /Zl /Gy /GF /Qpar- *.cpp /link /NOLOGO /OPT:REF /OPT:ICF /INCREMENTAL:NO /DEBUG:NONE /SUBSYSTEM:CONSOLE /NODEFAULTLIB chkstk_x64.obj kernel32.lib advapi32.lib user32.lib shell32.lib crypt32.lib bcrypt.lib onecore.lib netapi32.lib /ENTRY:main /OUT:%~dp0..\bin\Crux.exe
if errorlevel 1 exit /b 1

del /q *.obj *.ilk *.pdb *.tlog *.lastbuildstate 2>nul

echo [+] Built: %~dp0..\bin\Crux.exe
exit /b 0
