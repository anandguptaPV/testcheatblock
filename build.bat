@echo off
rem Builds build\cheatblock.exe with MSVC. Run from any prompt.
setlocal
set "ROOT=%~dp0"

where cl >nul 2>nul
if not errorlevel 1 goto build

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto novs
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR goto novs
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 goto novs

:build
if not exist "%ROOT%build" mkdir "%ROOT%build"
pushd "%ROOT%build"
cl /nologo /EHsc /W4 /O2 /std:c++17 /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
   "%ROOT%src\main.cpp" "%ROOT%src\config.cpp" "%ROOT%src\net_blocker.cpp" "%ROOT%src\app_blocker.cpp" ^
   /Fe:cheatblock.exe
set "RC=%ERRORLEVEL%"
popd
if not "%RC%"=="0" exit /b %RC%

copy /y "%ROOT%cheatblock.ini" "%ROOT%build\cheatblock.ini" >nul
echo Built %ROOT%build\cheatblock.exe
exit /b 0

:novs
echo ERROR: Visual Studio C++ build tools not found.
exit /b 1
