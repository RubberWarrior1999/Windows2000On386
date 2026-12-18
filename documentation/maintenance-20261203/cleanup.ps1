$ErrorActionPreference = 'Stop'
$taskRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$downloadsRoot = [IO.Path]::GetFullPath((Join-Path $taskRoot '..'))
$planPath = Join-Path $PSScriptRoot 'cleanup-plan.json'
$resultPath = Join-Path $PSScriptRoot 'cleanup-result.json'
if (Test-Path -LiteralPath $resultPath) { throw 'Cleanup result already exists; do not rerun automatically.' }
$plan = Get-Content -Raw -LiteralPath $planPath | ConvertFrom-Json
$recovery = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'recovery\manifest.json') | ConvertFrom-Json
$docs = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'documentation-check.json') | ConvertFrom-Json
if (-not $recovery.all_roundtrips_verified -or $docs.status -ne 'PASS') { throw 'Recovery/documentation gate failed.' }
foreach ($archive in $recovery.records) {
    $archivePath = Join-Path (Join-Path $PSScriptRoot 'recovery') $archive.archive
    if ((Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $archive.archive_sha256) { throw 'Recovery archive changed.' }
}
if ($plan.scope -ne $taskRoot) { throw 'Unexpected project scope.' }
$protectedPaths = @($plan.preserved | ForEach-Object { [IO.Path]::GetFullPath($_.path) })
$locks = @{}
$report = [ordered]@{status='PREFLIGHT'; scope=$taskRoot; deleted=@(); preserved=$plan.preserved; logical_bytes_removed=0; failed=$null; recursive_deletions=0; qemu_shared_installation_removed=$false}
function Save-Report { $report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $resultPath -Encoding utf8 }
try {
    # All paths and locks are checked before the first destructive operation.
    foreach ($row in @($plan.delete) + @($plan.preserved)) {
        $full = [IO.Path]::GetFullPath($row.path)
        $underProject = $full.StartsWith($taskRoot + '\', [StringComparison]::OrdinalIgnoreCase)
        $topIso = ([IO.Path]::GetDirectoryName($full) -eq $downloadsRoot) -and ([IO.Path]::GetFileName($full) -match '^Windows 2000 - 386 installer v\d+( experimental)?\.iso$')
        if (-not ($underProject -or $topIso)) { throw "Path outside authorized scope: $full" }
        $item = Get-Item -LiteralPath $full
        $ancestor = $item
        while ($null -ne $ancestor -and $ancestor.FullName.StartsWith($downloadsRoot,[StringComparison]::OrdinalIgnoreCase)) {
            if (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse point rejected: $($ancestor.FullName)" }
            $ancestor = if ($ancestor -is [IO.FileInfo]) { $ancestor.Directory } else { $ancestor.Parent }
        }
        if ($item.PSIsContainer -or $item.Length -ne $row.bytes) { throw "Size/type changed: $full" }
        $stream = [IO.File]::Open($full,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
        $locks[$full] = $stream
        $hasher = [Security.Cryptography.SHA256]::Create()
        try { $actual = [Convert]::ToHexString($hasher.ComputeHash($stream)).ToLowerInvariant() } finally { $hasher.Dispose() }
        if ($actual -ne $row.sha256) { throw "Hash changed: $full" }
    }
    foreach ($row in $plan.delete) {
        $full = [IO.Path]::GetFullPath($row.path)
        if ($protectedPaths -contains $full) { throw "Protected file in deletion list: $full" }
        if ($row.reason -eq 'OLD_PROJECT_ISO_EXACT_RECOVERY_ARCHIVED') {
            $record = @($recovery.records | Where-Object { $_.original_path -eq $full -and $_.sha256 -eq $row.sha256 -and $_.roundtrip_verified })
            if ($record.Count -ne 1) { throw "Missing exact recovery: $full" }
        }
    }
    $report.status = 'DELETING'
    Save-Report
    foreach ($row in $plan.delete) {
        $full = [IO.Path]::GetFullPath($row.path)
        $locks[$full].Dispose(); $locks.Remove($full)
        Remove-Item -LiteralPath $full -Force
        if (Test-Path -LiteralPath $full) { throw "File still present: $full" }
        $report.deleted += [ordered]@{path=$full; bytes=$row.bytes; sha256=$row.sha256; reason=$row.reason; removed=$true}
        $report.logical_bytes_removed += [long]$row.bytes
        Save-Report
    }
    $report.status='PASS'
    Save-Report
    Write-Output ("REMOVED {0} files; {1} logical bytes" -f $report.deleted.Count,$report.logical_bytes_removed)
} catch {
    $report.status='FAILED';$report.failed=$_.Exception.Message;Save-Report;throw
} finally {
    foreach ($stream in $locks.Values) { $stream.Dispose() }
}
