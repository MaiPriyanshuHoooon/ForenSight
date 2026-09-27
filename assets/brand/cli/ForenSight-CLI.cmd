@echo off
rem Double-click in Explorer: opens a console in this folder with the CLI ready to use.
rem A bare console exe run from Explorer prints usage and closes at once, which looks broken.
cd /d "%~dp0"
ForenSight-cli.exe --help
echo.
echo ----------------------------------------------------------------------------
echo This window stays open. Run commands as:
echo.
echo     ForenSight-cli list-modules
echo     ForenSight-cli scan --module ^<id^> --output ^<folder^> --case-number ^<number^> --license ..\..\license.forensight
echo.
echo Most modules need administrator rights: right-click this file and choose
echo "Run as administrator". Reports belong on this drive (..\..\cases), never on
echo the machine being examined.
echo ----------------------------------------------------------------------------
cmd /k
