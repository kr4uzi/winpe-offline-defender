@echo off
rem Builds winpe-base.wim inside Windows PE. build-base.py boots the ADK's plain winpe.wim with wimboot, which puts
rem this file, winpeshl.ini, base.img (a copy of winpe.wim; wimboot would boot a second .wim) and the optional
rem components into X:\Windows\System32. Disks: a blank one of 60 GB (scratch, made NTFS here), a FAT32 one with
rem OUTPUT.TAG (gets the result and the logs) and, unless the base is to stay unpatched, a CD with the cumulative
rem update, the checkpoint updates it builds on and ORDER.TXT (the .msu files, the update itself last). Progress
rem goes to OUTPUT\build.log and COM1. At the end the PE shuts down.
rem DISM cannot mount an image here (Access is denied, even read-only), so the image is applied to a folder,
rem serviced there and captured again.
setlocal enabledelayedexpansion
set IN=X:\Windows\System32
set O=
for %%d in (C D E F G H I J K L M N P Q R T U V W Y Z) do if not defined O if exist %%d:\OUTPUT.TAG set O=%%d:
if not defined O (
	echo build-base: no output disk
	wpeutil shutdown
	goto :eof
)
set LOG=%O%\build.log
mkdir %O%\logs 2>nul
call :com1
call :log "Windows PE started; output on %O%"

rem the scratch disk: the one of 60 GB (the output disk is smaller)
(echo list disk) > X:\list.txt
set DISK=
for /f "tokens=2,4,5" %%a in ('diskpart /s X:\list.txt ^| find "Disk "') do if "%%b %%c"=="60 GB" set DISK=%%a
if not defined DISK call :fail "no blank 60 GB scratch disk" & goto :abort
(echo select disk %DISK%& echo clean& echo create partition primary& echo format fs=ntfs quick label=SCRATCH& echo assign letter=S) > X:\scratch.txt
diskpart /s X:\scratch.txt > %O%\logs\diskpart.txt 2>&1
if not exist S:\ call :fail "the scratch disk %DISK% could not be formatted" & goto :abort
mkdir S:\image S:\scratch

set L=
for %%d in (C D E F G H I J K L M N P Q R T U V W Y Z) do if not defined L if exist %%d:\ORDER.TXT set L=%%d:
if not defined L call :log "no update CD: the base gets no cumulative update"

set DISM=dism /English /LogPath:%O%\logs\dism.log /ScratchDir:S:\scratch
for /f "tokens=2" %%v in ('dism /English /? ^| find "Version:"') do call :log "DISM %%v"

call :step "apply" %DISM% /Apply-Image /ImageFile:%IN%\base.img /Index:1 /ApplyDir:S:\image || goto :abort
for %%p in (WinPE-WMI WinPE-WMI_en-us WinPE-SecureStartup WinPE-SecureStartup_en-us) do (
	call :step "add %%p" %DISM% /Image:S:\image /Add-Package /PackagePath:%IN%\%%p.cab || goto :abort
)
if defined L (
	rem the update itself, the last of ORDER.TXT: DISM takes the checkpoint updates it builds on from the same folder
	rem and adds them first (adding a checkpoint update by itself next to a newer one fails: 0x80070228)
	for /f "usebackq delims=" %%u in ("%L%\ORDER.TXT") do set LCU=%%u
	call :step "add !LCU!" %DISM% /Image:S:\image /Add-Package /PackagePath:%L%\!LCU! || goto :abort
	call :step "cleanup" %DISM% /Image:S:\image /Cleanup-Image /StartComponentCleanup /ResetBase || goto :abort
)
%DISM% /Image:S:\image /Get-Packages /Format:Table > %O%\packages.txt 2>&1
call :step "capture" %DISM% /Capture-Image /ImageFile:%O%\winpe-base.wim /CaptureDir:S:\image /Name:WinPE /Compress:max || goto :abort
echo ok> %O%\RESULT.TXT
call :log "done"
call :finish
goto :eof

:abort
call :finish
goto :eof

rem a DISM step: logs its start, end and exit code; fails the build when it fails
:step
set NAME=%~1
shift
set ARGS=
:args
if [%1]==[] goto :run
set ARGS=%ARGS% %1
shift
goto :args
:run
call :log "%NAME% ..."
%ARGS% >> %O%\logs\dism-out.txt 2>&1
set RC=%errorlevel%
if not "%RC%"=="0" if not "%RC%"=="3010" (
	call :fail "%NAME% failed: exit code %RC%"
	exit /b 1
)
call :log "%NAME%: ok (%RC%)"
exit /b 0

:fail
call :log "FAILED: %~1"
echo %~1> %O%\RESULT.TXT
exit /b 1

:finish
copy /y X:\Windows\Logs\DISM\dism.log %O%\logs\dism-pe.log >nul 2>&1
xcopy /y /q X:\Windows\Logs\CBS\*.log %O%\logs\ >nul 2>&1
call :log "shutting down"
wpeutil shutdown
exit /b 0

:log
echo %date% %time% %~1>> %LOG%
echo build-base: %~1>COM1 2>nul
exit /b 0

rem WinPE gives serial ports no COM name: name the first one COM1 (for the progress lines)
:com1
set PORT=
for /f "delims=" %%k in ('reg query HKLM\SYSTEM\CurrentControlSet\Enum\ACPI\PNP0501 2^>nul ^| find "PNP0501\"') do if not defined PORT set PORT=%%k
if not defined PORT exit /b 0
reg query "%PORT%\Device Parameters" /v PortName >nul 2>&1 && exit /b 0
reg add "%PORT%\Device Parameters" /v PortName /t REG_SZ /d COM1 /f >nul
for /f "tokens=7 delims=\" %%a in ("%PORT%") do pnputil /restart-device "ACPI\PNP0501\%%a" >nul 2>&1
exit /b 0
