$ErrorActionPreference = 'Stop'
$taskRoot = $PSScriptRoot
$vmPath = Join-Path $taskRoot 'vm\windows2000-386-v21'
$exePath = Join-Path $taskRoot 'emulator52\86Box.exe'
$romPath = [IO.Path]::GetFullPath((Join-Path $taskRoot '..\xp486-cpuid\emulator\86Box\roms'))
$globalConfig = Join-Path $taskRoot 'emulator52\86box_global.cfg'
foreach ($item in @($exePath, $romPath, $globalConfig, (Join-Path $vmPath '86box.cfg'), (Join-Path $vmPath 'windows2000-v21-2gb.img'))) {
    if (-not (Test-Path -LiteralPath $item)) { throw "Missing launch input: $item" }
}
if (@(Get-Process 86Box -ErrorAction SilentlyContinue).Count -ne 0) {
    throw 'Close the existing 86Box instance before launching the preserved v21 copy.'
}
$arguments = @('-P', ('"' + $vmPath + '"'), '-R', ('"' + $romPath + '"'),
    '-O', ('"' + $globalConfig + '"'), '-V', '"Windows 2000 - compatibility v21"')
$vmProcess = Start-Process -FilePath $exePath -ArgumentList $arguments -WorkingDirectory $vmPath -WindowStyle Normal -PassThru
[pscustomobject]@{
    pid = $vmProcess.Id
    executable = $exePath
    start_utc = $vmProcess.StartTime.ToUniversalTime().ToString('o')
    vm = $vmPath
    arguments = $arguments
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $taskRoot 'reports\iteration21-launch.json') -Encoding utf8
$vmProcess | Select-Object Id, Path, StartTime
