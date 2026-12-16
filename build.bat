@echo off
rem Builds build\cheatblock.exe with MSVC. Run from any prompt.
rem
rem   build.bat                              session server http://127.0.0.1:8000
rem   build.bat https://exam.example.com     session server baked into the exe
rem
rem The session server is where an exe downloaded from the exam page as
rem cheatblock_<token>.exe reports to (see src\session.h).
setlocal
set "ROOT=%~dp0"
set "SERVER=%~1"
if "%SERVER%"=="" set "SERVER=http://127.0.0.1:8000"

where cl >nul 2>nul
if not errorlevel 1 goto build

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto novs
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR goto novs
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 goto novs

:build
if not exist "%ROOT%build\gen" mkdir "%ROOT%build\gen"
> "%ROOT%build\gen\server_url.h" echo #define CB_SERVER_URL L"%SERVER%"
pushd "%ROOT%build"
cl /nologo /EHsc /W4 /O2 /std:c++17 /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
   /I "%ROOT%build\gen" ^
   "%ROOT%src\main.cpp" "%ROOT%src\config.cpp" "%ROOT%src\net_blocker.cpp" "%ROOT%src\app_blocker.cpp" ^
   "%ROOT%src\enforce.cpp" "%ROOT%src\http.cpp" "%ROOT%src\session.cpp" ^
   /Fe:cheatblock.exe
set "RC=%ERRORLEVEL%"
popd
if not "%RC%"=="0" exit /b %RC%

copy /y "%ROOT%cheatblock.ini" "%ROOT%build\cheatblock.ini" >nul
echo Built %ROOT%build\cheatblock.exe (session server %SERVER%)
exit /b 0

:novs
echo ERROR: Visual Studio C++ build tools not found.
exit /b 1
