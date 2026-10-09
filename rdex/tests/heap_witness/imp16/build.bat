@echo off
rem Task K2 fix round G5b: the dllimport witness (see main.cpp).
rem build.bat <x64|x86> <cl optimisation, e.g. /O2> <vcvarsall arch: x64 | x64_x86>
rem Output under build\<arch><opt>\ next to this file; then run
rem   witness16.exe witness16.dmp
rem there to write the dump while a thread is parked in the inlined constructor.
set ARCH=%1
set OPT=%2
set SRC=%~dp0
set OUT=%SRC%build\%ARCH%%OPT:/=-%
if not exist "%OUT%" mkdir "%OUT%"
call "C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvarsall.bat" %3 >nul
cd /d "%OUT%"
cl /nologo /W3 /MD %OPT% /EHsc /Zi /LD /Feimp16.dll "%SRC%imp16.cpp" /link /DEBUG:FULL || exit /b 1
cl /nologo /W3 /MD %OPT% /EHsc /Zi /GR- /LD /Feparker.dll "%SRC%parker.cpp" imp16.lib /link /DEBUG:FULL || exit /b 1
cl /nologo /W3 /MD %OPT% /EHsc /Zi /Fewitness16.exe "%SRC%main.cpp" parker.lib imp16.lib dbghelp.lib /link /DEBUG:FULL || exit /b 1
