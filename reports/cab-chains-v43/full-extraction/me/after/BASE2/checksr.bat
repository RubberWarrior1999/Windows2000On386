@ECHO OFF

ebdundo /check
if errorlevel 1 goto Exit

echo.
echo.
echo System Restore detects that a restore was the last operation completed.
echo It is recommended you now revert the changes to your system made by
echo System Restore and restart before you proceed. If you choose not to revert
echo these changes, this option will no longer be available.
echo.
echo   1. Revert the Restore changes made to my system.
echo   2. Do not revert the Restore changes made to my system.
echo.
echo Enter a choice:

ebdundo /askandrun
if not errorlevel 8 goto Done

echo.
echo System Restore did not revert the changes made by the last restore operation.
echo.
goto Exit

:Done
echo.
echo System Restore reverted the changes made by the last restore operation.
echo.
echo Remove disks from the floppy disk drives and press CTRL+ALT+DELETE to
echo restart your computer.
echo.
pause >nul

:Exit
