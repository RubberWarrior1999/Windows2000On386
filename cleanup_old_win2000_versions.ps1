param([switch]$Apply)
$ErrorActionPreference='Stop'
$taskRoot=(Resolve-Path -LiteralPath $PSScriptRoot).Path
if($taskRoot -ne 'C:\Users\user\Downloads\win2000-386-plan'){throw 'Unexpected workspace'}
$taskDownloads=(Resolve-Path -LiteralPath (Split-Path $taskRoot)).Path
$taskVmRoot=(Resolve-Path -LiteralPath (Join-Path $taskRoot 'vm')).Path
$taskKeepSource=Join-Path $taskVmRoot 'windows2000-386-v24-clean-test'
$taskKeepTarget=Join-Path $taskVmRoot 'windows2000-386-v26'
$taskDiskSource=Join-Path $taskKeepSource 'windows2000-v24-2gb.img'
$taskDiskTarget=Join-Path $taskKeepTarget 'windows2000-v26-2gb.img'
$taskIso=Join-Path $taskDownloads 'Windows 2000 - 386 installer v26 experimental.iso'
$taskReport=Join-Path $taskRoot 'reports\cleanup-old-versions-20261014'

function Assert-DirectChild([string]$Path,[string]$Parent){
    $taskResolved=(Resolve-Path -LiteralPath $Path).Path
    if([IO.Path]::GetDirectoryName($taskResolved) -ne $Parent){throw "Outside intended parent: $taskResolved"}
    return $taskResolved
}
function Assert-NoReparse([string]$Path){
    $taskItem=Get-Item -LiteralPath $Path -Force
    if($taskItem.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Reparse point not allowed: $Path"}
    if($taskItem.PSIsContainer){
        foreach($taskChild in Get-ChildItem -LiteralPath $Path -Force){Assert-NoReparse $taskChild.FullName}
    }
}
function Get-ExclusiveHash([string]$Path){
    $taskStream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
    $taskHasher=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($taskHasher.ComputeHash($taskStream))).Replace('-','').ToLowerInvariant()}
    finally{$taskHasher.Dispose();$taskStream.Dispose()}
}
if(Test-Path -LiteralPath $taskKeepTarget){throw 'Final folder already exists; inspect before retrying'}
Assert-NoReparse $taskVmRoot
$null=Assert-DirectChild $taskKeepSource $taskVmRoot
$null=Assert-DirectChild $taskIso $taskDownloads
$taskIsoExpected='87e841028cc58c2f98ea6458f18edc0d28c363998102dfa5b6916a42daa4d460'
if((Get-FileHash -LiteralPath $taskIso -Algorithm SHA256).Hash.ToLowerInvariant() -ne $taskIsoExpected){throw 'Final ISO hash mismatch'}
$taskVmDirs=@(Get-ChildItem -LiteralPath $taskVmRoot -Directory -Force | Where-Object {$_.FullName -ne $taskKeepSource})
foreach($taskDir in $taskVmDirs){
    if($taskDir.Name -notmatch '^(windows2000-386-v\d+(-sfc-control)?|serial-diagnostic-v17)$'){throw "Unexpected VM directory: $($taskDir.Name)"}
    $null=Assert-DirectChild $taskDir.FullName $taskVmRoot
}
$taskOldIsos=@(Get-ChildItem -LiteralPath $taskDownloads -File -Force | Where-Object {$_.Name -match '^Windows 2000 - 386 installer v\d+ experimental\.iso$' -and $_.FullName -ne $taskIso})
$taskOldLinks=@(Get-ChildItem -LiteralPath $taskDownloads -File -Force | Where-Object {$_.Name -match '^Windows 2000 - 386 v\d+\.lnk$' -and $_.Name -ne 'Windows 2000 - 386 v26.lnk'})
$taskOldHashes=@(Get-ChildItem -LiteralPath $taskDownloads -File -Force | Where-Object {$_.Name -match '^Windows 2000 - 386 installer v\d+ experimental\.iso\.sha256$' -and $_.Name -ne 'Windows 2000 - 386 installer v26 experimental.iso.sha256'})
$taskBackupNames=@(
 'reports\v7-installed-boot-correction\windows2000-v7-2gb.img',
 'reports\v7-installed-boot-correction\boot-cd-386.before.img',
 'reports\v16-boot-logo-20261011T195327Z\boot-cd-386.original.img',
 'reports\v16-boot-logo-20261011T195327Z\boot-cd-386.logo-enabled.img',
 'reports\v18-resume-20261013T051036Z\boot-cd-386.img'
)
$taskBackups=@(foreach($taskName in $taskBackupNames){
    $taskPath=Join-Path $taskRoot $taskName
    if(Test-Path -LiteralPath $taskPath){
        $taskResolved=(Resolve-Path -LiteralPath $taskPath).Path
        if(-not $taskResolved.StartsWith((Join-Path $taskRoot 'reports')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Backup outside reports'}
        Assert-NoReparse $taskResolved;Get-Item -LiteralPath $taskResolved
    }
})
# Approval review requires separate explicit authorization for report evidence.
# Keep every backup image in reports; only old VM folders and ISO artifacts go.
$taskFiles=@($taskOldIsos)+@($taskOldLinks)+@($taskOldHashes)
foreach($taskFile in $taskFiles){
    Assert-NoReparse $taskFile.FullName
    if($taskFile.FullName -eq $taskIso -or $taskFile.FullName -eq $taskDiskSource){throw 'Retained file entered removal list'}
}
if(-not (Test-Path -LiteralPath $taskReport)){New-Item -ItemType Directory -Path $taskReport | Out-Null}
Copy-Item -LiteralPath (Join-Path $taskKeepSource '86box.cfg') -Destination (Join-Path $taskReport 'current-user-before.cfg')
Copy-Item -LiteralPath (Join-Path $taskVmRoot 'windows2000-386-v24\86box.cfg') -Destination (Join-Path $taskReport 'Samuel-InPort-verified-before.cfg')
$taskLogical=0L
foreach($taskDir in $taskVmDirs){foreach($taskFile in Get-ChildItem -LiteralPath $taskDir.FullName -File -Recurse -Force){$taskLogical+=$taskFile.Length}}
foreach($taskFile in $taskFiles){$taskLogical+=$taskFile.Length}
$taskPlan=[ordered]@{
 utc=[DateTime]::UtcNow.ToString('o');scope='Windows 2000 project only; user requested removal of all older VMs and ISOs'
 retained_source_vm=$taskKeepSource;retained_final_vm=$taskKeepTarget;retained_disk=$taskDiskTarget;retained_iso=$taskIso;retained_iso_sha256=$taskIsoExpected
 delete_vm_directories=@($taskVmDirs.FullName);delete_files=@($taskFiles | ForEach-Object {[ordered]@{path=$_.FullName;bytes=$_.Length}})
 vm_directories_to_remove=$taskVmDirs.Count;old_iso_count=$taskOldIsos.Count;backup_images_to_delete=0;preserved_report_backup_images=@($taskBackups.FullName)
 logical_bytes_scheduled=$taskLogical;note='Logical size includes sparse/compressed files and a duplicate hardlink; actual space will be measured.'
 documentation_reports_code_preserved=$true;other_operating_system_projects_preserved=$true
}
$taskPlan | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $taskReport 'plan.json') -Encoding utf8
if(-not $Apply){$taskPlan | ConvertTo-Json -Depth 4;exit 0}

# The process check requires the host process inventory, not sandbox visibility.
$taskProcesses=@(Get-CimInstance Win32_Process -Filter "Name='86Box.exe'")
if($taskProcesses.Count){throw '86Box is open; no removal performed'}
$taskFreeBefore=(Get-PSDrive -Name C).Free
$taskDiskHash=Get-ExclusiveHash $taskDiskSource
$taskEmulator=(Resolve-Path -LiteralPath (Join-Path $taskRoot 'emulator52\86Box.exe')).Path
$taskRoms=(Resolve-Path -LiteralPath (Join-Path $taskDownloads 'winme-386-audit\vm\install-386-v1\roms')).Path
# Same-volume directory/file rename, no new 2 GiB copy and no guest changes.
Move-Item -LiteralPath $taskKeepSource -Destination $taskKeepTarget
Move-Item -LiteralPath (Join-Path $taskKeepTarget 'windows2000-v24-2gb.img') -Destination $taskDiskTarget
$taskCfgPath=Join-Path $taskKeepTarget '86box.cfg'
$taskCfg=[IO.File]::ReadAllText($taskCfgPath)
$taskCfg=[regex]::Replace($taskCfg,'(?m)^hdd_01_fn\s*=.*$','hdd_01_fn = windows2000-v26-2gb.img')
$taskCfg=[regex]::Replace($taskCfg,'(?m)^cdrom_01_image_path\s*=.*$','cdrom_01_image_path = '+$taskIso.Replace('\','/'))
$taskCfg=[regex]::Replace($taskCfg,'(?m)^cdrom_\d+_image_history_\d+\s*=.*\r?\n','')
if($taskCfg -match 'installer v(19|25) experimental.iso' -or $taskCfg -match 'windows2000-v24-2gb.img'){throw 'Stale references in final configuration'}
[IO.File]::WriteAllText($taskCfgPath,$taskCfg,[Text.UTF8Encoding]::new($false))
if((Get-ExclusiveHash $taskDiskTarget) -ne $taskDiskHash){throw 'Retained disk changed during consolidation'}
$taskVerified=[IO.File]::ReadAllText((Join-Path $taskReport 'Samuel-InPort-verified-before.cfg'))
$taskVerified=[regex]::Replace($taskVerified,'(?m)^hdd_01_fn\s*=.*$','hdd_01_fn = windows2000-v26-2gb.img')
$taskVerified=[regex]::Replace($taskVerified,'(?m)^cdrom_01_image_path\s*=.*$','cdrom_01_image_path = '+$taskIso.Replace('\','/'))
$taskVerified=[regex]::Replace($taskVerified,'(?m)^cdrom_\d+_image_history_\d+\s*=.*\r?\n','')
[IO.File]::WriteAllText((Join-Path $taskKeepTarget '86box-Samuel-InPort-verified.cfg'),$taskVerified,[Text.UTF8Encoding]::new($false))
$taskShell=New-Object -ComObject WScript.Shell
$taskShortcut=$taskShell.CreateShortcut((Join-Path $taskDownloads 'Windows 2000 - 386 v26.lnk'))
$taskShortcut.TargetPath=$taskEmulator
$taskShortcut.Arguments='-R "'+$taskRoms+'" -P "'+$taskKeepTarget+'" -C "'+$taskCfgPath+'"'
$taskShortcut.WorkingDirectory=Split-Path $taskEmulator
$taskShortcut.Description='Windows 2000 current installation v26; preserves latest user hardware settings'
$taskShortcut.Save()
$taskDeleted=@()
foreach($taskDir in $taskVmDirs){
    $taskExact=Assert-DirectChild $taskDir.FullName $taskVmRoot
    Assert-NoReparse $taskExact
    if($taskExact -eq $taskKeepTarget){throw 'Retained folder entered removal loop'}
    Remove-Item -LiteralPath $taskExact -Recurse -Force
    $taskDeleted+=$taskExact
}
foreach($taskFile in $taskFiles){
    $taskExact=(Resolve-Path -LiteralPath $taskFile.FullName).Path
    if($taskExact -eq $taskIso -or $taskExact -eq $taskDiskTarget){throw 'Retained file entered removal loop'}
    Remove-Item -LiteralPath $taskExact -Force
    $taskDeleted+=$taskExact
}
$taskRemaining=@(Get-ChildItem -LiteralPath $taskVmRoot -Directory -Force)
if($taskRemaining.Count -ne 1 -or $taskRemaining[0].FullName -ne $taskKeepTarget){throw 'Unexpected remaining VM directories'}
$taskRemainingIso=@(Get-ChildItem -LiteralPath $taskDownloads -File | Where-Object {$_.Name -match '^Windows 2000 - 386 installer v\d+ experimental\.iso$'})
if($taskRemainingIso.Count -ne 1 -or $taskRemainingIso[0].FullName -ne $taskIso){throw 'Unexpected remaining project ISOs'}
if((Get-FileHash -LiteralPath $taskIso -Algorithm SHA256).Hash.ToLowerInvariant() -ne $taskIsoExpected){throw 'Final ISO verification failed'}
$taskFreeAfter=(Get-PSDrive -Name C).Free
$taskResult=[ordered]@{
 utc=[DateTime]::UtcNow.ToString('o');status='complete';retained_vm=$taskKeepTarget;retained_disk=$taskDiskTarget;retained_disk_sha256=$taskDiskHash
 retained_iso=$taskIso;retained_iso_sha256=$taskIsoExpected;retained_disk_bytes_unchanged=$true
 retained_latest_user_hardware_settings=$true;alternate_verified_config=(Join-Path $taskKeepTarget '86box-Samuel-InPort-verified.cfg')
 deleted_vm_directories=$taskVmDirs.Count;deleted_isos=$taskOldIsos.Count;deleted_backup_images=0;preserved_report_backup_images=@($taskBackups.FullName);deleted_paths=$taskDeleted
 approval_review='Report backup deletion rejected as not explicitly authorized; five report backup images preserved pending separate approval'
 free_bytes_before=$taskFreeBefore;free_bytes_after=$taskFreeAfter;observed_free_space_increase_bytes=($taskFreeAfter-$taskFreeBefore)
 vm_started=$false;documentation_reports_code_preserved=$true;other_operating_system_projects_preserved=$true
}
$taskResult | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $taskReport 'result.json') -Encoding utf8
$taskResult | ConvertTo-Json -Depth 4
