@echo off
rem Build the ForenRam driver + loader. Usage: build.cmd [arm64|x64]   (default arm64 = this VM's arch)
rem Direct cl/link rather than MSBuild: this host has the WDK headers and libs but NOT the WDK's
rem MSBuild integration (no WindowsDriver VC targets, no Windows Kits\10\build), so a .vcxproj
rem driver project cannot build here at all.
setlocal enabledelayedexpansion

set "ARCH=%~1"
if "%ARCH%"=="" set "ARCH=arm64"

set "VS=C:\Program Files\Microsoft Visual Studio\18\Community"
set "KIT=C:\Program Files (x86)\Windows Kits\10"
set "KV=10.0.28000.0"
set "HERE=%~dp0"
set "OUT=%HERE%build\%ARCH%"

if /i "%ARCH%"=="arm64" (
    set "VCVARS=vcvarsarm64.bat"
    set "KDEF=/D_ARM64_ /DARM64"
    set "LMACH=ARM64"
) else if /i "%ARCH%"=="x64" (
    set "VCVARS=vcvarsarm64_amd64.bat"
    set "KDEF=/D_AMD64_ /DAMD64"
    set "LMACH=X64"
) else (
    echo build: unknown arch "%ARCH%", expected arm64 or x64
    exit /b 2
)

call "%VS%\VC\Auxiliary\Build\%VCVARS%" >nul || exit /b 1
if not exist "%OUT%" mkdir "%OUT%"

echo === driver (%ARCH%) ===
rem The kernel headers must fully replace the user-mode ones, so INCLUDE/LIB are rebuilt, not appended to.
setlocal
set "INCLUDE=%KIT%\Include\%KV%\km;%KIT%\Include\%KV%\shared;%KIT%\Include\%KV%\km\crt"
set "LIB=%KIT%\Lib\%KV%\km\%ARCH%"
cl /nologo /c /W4 /WX /O2 /Zi /kernel /GS- %KDEF% /D_WIN64 /DNTDDI_VERSION=0x0A000010 /D_WIN32_WINNT=0x0A00 ^
   /Fo"%OUT%\forenram.obj" /Fd"%OUT%\forenram.pdb" "%HERE%driver\forenram.c" || exit /b 1
link /nologo /DRIVER /SUBSYSTEM:NATIVE,10.00 /ENTRY:DriverEntry /NODEFAULTLIB /RELEASE /DEBUG ^
   /INCREMENTAL:NO /MANIFEST:NO /OPT:REF /OPT:ICF /MACHINE:%LMACH% ^
   /OUT:"%OUT%\forenram.sys" "%OUT%\forenram.obj" ^
   ntoskrnl.lib hal.lib wdmsec.lib ksecdd.lib libcntpr.lib bufferoverflowfastfailk.lib || exit /b 1
endlocal

echo === sign driver ===
rem No /t timestamp URL on purpose: ForenSight builds and runs with zero network access.
"%KIT%\bin\%KV%\arm64\signtool.exe" sign /fd sha256 /sm /s My /n "ForenSight Test Signing" ^
   "%OUT%\forenram.sys" || exit /b 1

echo === loader (%ARCH%) ===
rem The SIGNED driver is compiled into the exe as an RCDATA resource, so the acquirer ships as one
rem file. That is why the driver is built and signed before the loader, not after.
rc /nologo /fo "%OUT%\forenram_res.res" /i "%OUT%" "%HERE%loader\forenram.rc" || exit /b 1
cl /nologo /c /W4 /WX /O2 /EHsc /std:c++17 /DUNICODE /D_UNICODE ^
   /Fo"%OUT%\loader.obj" "%HERE%loader\forenram.cpp" || exit /b 1
link /nologo /INCREMENTAL:NO /MACHINE:%LMACH% /OUT:"%OUT%\forenram.exe" ^
   "%OUT%\loader.obj" "%OUT%\forenram_res.res" advapi32.lib bcrypt.lib || exit /b 1

echo === built %OUT% ===
dir /b "%OUT%\forenram.sys" "%OUT%\forenram.exe"
