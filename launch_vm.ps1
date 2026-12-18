param([ValidateRange(3,99)][int]$Iteration)
$ErrorActionPreference = 'Stop'
$taskProject = 'C:\Users\user\Downloads\win2000-386-plan'
$taskVmRoot = Join-Path $taskProject ('vm\windows2000-386-v' + $Iteration)
$taskEmulator = Join-Path $taskProject 'emulator52\86Box.exe'
$taskRoms = 'C:\Users\user\Downloads\nt4-386-audit\emulator52\roms'
$taskConfig = Get-Content -LiteralPath (Join-Path $taskVmRoot '86box.cfg') -Raw
if (($taskConfig -notmatch 'cpu_family = am386dx') -or ($taskConfig -notmatch 'mem_size = 32768')) { throw 'VM CPU/RAM config mismatch' }
if (-not (Test-Path -LiteralPath ('C:\Users\user\Downloads\Windows 2000 - 386 installer v' + $Iteration + ' experimental.iso'))) { throw 'Missing ISO' }
$taskArgs = '-P "' + $taskVmRoot + '" -R "' + $taskRoms + '" -L "' + $taskVmRoot + '\86box.log" -V "Windows 2000 - Am386DX40 - v' + $Iteration + '"'
$taskShortcut = (New-Object -ComObject WScript.Shell).CreateShortcut('C:\Users\user\Downloads\Windows 2000 - 386 v' + $Iteration + '.lnk')
$taskShortcut.TargetPath = $taskEmulator
$taskShortcut.Arguments = $taskArgs
$taskShortcut.WorkingDirectory = $taskVmRoot
$taskShortcut.Save()
Start-Process -FilePath $taskEmulator -ArgumentList $taskArgs -WorkingDirectory $taskVmRoot -WindowStyle Normal -PassThru | Select-Object Id,ProcessName
