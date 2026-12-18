@echo off
if (%1)==() goto egress
if (%2)==() goto egress
move /y %1\select.exe %2\select.exe
move /y %1\pcsa.exe %2\pcsa.exe
move /y %1\srm.exe %2\srm.exe
move /y %1\instl50.dll %2\instl50.dll
move /y %1\instl51.dll %2\instl51.dll
move /y %1\deccore.vxd %2\deccore.vxd
move /y %1\declicl.vxd %2\declicl.vxd
find /i "select.exe" %2\startnet.bat >nul
if not errorlevel 1 goto egress
set pcsa=%2
if exist %2\cfg0001.tpl %2\select /template=%2\cfg0001.tpl /timeout=1
if not exist %2\cfg0001.tpl %2\select /timeout=45
set pcsa=
:egress
echo echo.>%1\_pwmove.bat
