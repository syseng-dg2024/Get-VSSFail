# Requires -RunAsAdministrator
# Written in part by AI. please view and test before using in production.
[CmdletBinding(PositionalBinding=$false)]
param(
    [int]$LastHours = 72,
    [string]$FailureTime = '',
    [int]$WindowMinutes = 30,
    [string]$LogPath = 'C:\Program Files\Microsoft SQL Server\90\Shared\SqlWriterLogger.txt',
    [string]$CoveLogPath = 'C:\ProgramData\MXB\Backup Manager\logs',
    [string[]]$ExtraLogPath = @('C:\ProgramData\Veeam\Backup', 'C:\ProgramData\Veeam\Logs'),
    [string]$ReportDir = $(if ($PSScriptRoot) { Join-Path $PSScriptRoot 'Report' } else { 'C:\Temp\Get-VSSFail\Report' })
)

$now    = Get-Date
$cutoff = $now.AddHours(-$LastHours)
$hrRx   = '0x8[0-9A-Fa-f]{7}'
$tzName = 'local'
try { $tzName = (Get-TimeZone).StandardName } catch { $tzName = 'local' }
$hrMeaning = @{
    '0x80042301' = 'VSS_E_BAD_STATE: a call was made while the object was in an incorrect state for that function; usually a follow-on error.'
    '0x800423F2' = 'VSS_E_WRITERERROR_TIMEOUT: a writer did not respond in time.'
    '0x80042302' = 'VSS_E_OBJECT_NOT_FOUND: shadow copy or object not found.'
    '0x8004230F' = 'The shadow copy provider had an unexpected error processing the operation.'
    '0x80042409' = 'Writer status not available; a writer may have reached its backup/restore session limit.'
    '0x80070005' = 'E_ACCESSDENIED: permission problem.'
}

# ---- Helpers (Constrained Language Mode safe)
function Enc($s) {
    $t = [string]$s
    $t = $t -replace '&', '&'
    $t = $t -replace '<', '<'
    $t = $t -replace '>', '>'
    $t = $t -replace '"', '"'
    return $t
}
function SundayOnOrAfter($y, $m, $d) {
    $x = Get-Date -Year $y -Month $m -Day $d -Hour 0 -Minute 0 -Second 0 -Millisecond 0
    while ($x.DayOfWeek -ne 'Sunday') { $x = $x.AddDays(1) }
    return $x
}
function ToEastern($t) {
    $u = ([datetime]$t).ToUniversalTime()
    $y = $u.Year
    $dstStart = (SundayOnOrAfter $y 3 8).AddHours(7)    # 2nd Sunday in March, 2:00 AM EST = 07:00 UTC
    $dstEnd   = (SundayOnOrAfter $y 11 1).AddHours(6)   # 1st Sunday in November, 2:00 AM EDT = 06:00 UTC
    $off = -5
    if ($u -ge $dstStart -and $u -lt $dstEnd) { $off = -4 }
    return $u.AddHours($off)
}
function Fmt($t) { if ($t) { return (ToEastern $t).ToString('yyyy-MM-dd hh:mm:ss.fff tt') } return '' }
function Stamp($s) { try { return [datetime]([string]$s) } catch { return $null } }
function R1($x) { if ($null -eq $x) { return $null } return ([double]([int64]([double]$x * 10))) / 10 }
function AbsV($x) { if ($x -lt 0) { return (0 - $x) } return $x }
function Tbl($items, [string[]]$props) {
    $rows = @()
    foreach ($i in $items) {
        $cells = @()
        foreach ($p in $props) { $v = [string]$i.$p; $cells += ('<td>' + (Enc $v) + '</td>') }
        $rows += ('<tr>' + ($cells -join '') + '</tr>')
    }
    if ($rows.Count -eq 0) { return '<p class="none">None found.</p>' }
    $head = ''
    foreach ($p in $props) { $head += ('<th>' + (Enc $p) + '</th>') }
    return ('<table><tr>' + $head + '</tr>' + ($rows -join '') + '</table>')
}

$ftParam = $null
if ($FailureTime) { $ftParam = Stamp $FailureTime }
if ($FailureTime -and -not $ftParam) { throw "Cannot read -FailureTime '$FailureTime'. Use quotes, for example '12/20/2026 8:00 PM'." }

# ---- 1. Environment
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$hv = 'Physical or unknown'
if ($cs.Manufacturer -match 'VMware') { $hv = 'VMware' }
elseif ($cs.Manufacturer -match 'Microsoft' -and $cs.Model -match 'Virtual Machine') { $hv = 'Hyper-V' }
elseif ($cs.Model -match 'KVM|QEMU|VirtualBox|Xen') { $hv = $cs.Model }
$svcRows = @()
foreach ($n in 'VSS','swprv','VMTools','vmicvss','vmicheartbeat','SQLWriter') {
    $s = Get-Service -Name $n -ErrorAction SilentlyContinue
    if ($s) { $svcRows += [pscustomobject]@{ Service=$n; Status=[string]$s.Status; StartType=[string]$s.StartType } }
}
$vols = @()
foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) {
    $pct = $null; if ($d.Size) { $pct = R1 (100 * $d.FreeSpace / $d.Size) }
    $vols += [pscustomobject]@{ Drive=$d.DeviceID; SizeGB=(R1 ($d.Size/1GB)); FreeGB=(R1 ($d.FreeSpace/1GB)); FreePct=$pct }
}

# ---- 2. VSS writers and providers (current state)
$writers = @(); $cur = $null
foreach ($l in @(& vssadmin list writers 2>&1)) {
    $t2 = [string]$l
    if ($t2 -match "^Writer name:\s+'(.+)'") { $cur = [pscustomobject]@{ Name=$Matches[1]; State=''; LastError='' }; $writers += $cur }
    elseif ($cur -and $t2 -match '^\s+State:\s+(.+)$') { $cur.State = $Matches[1].Trim() }
    elseif ($cur -and $t2 -match '^\s+Last error:\s+(.+)$') { $cur.LastError = $Matches[1].Trim() }
}
$providers = @(); $cur = $null
foreach ($l in @(& vssadmin list providers 2>&1)) {
    $t2 = [string]$l
    if ($t2 -match "^Provider name:\s+'(.+)'") { $cur = [pscustomobject]@{ Name=$Matches[1]; Type=''; Version='' }; $providers += $cur }
    elseif ($cur -and $t2 -match '^\s+Provider type:\s+(.+)$') { $cur.Type = $Matches[1].Trim() }
    elseif ($cur -and $t2 -match '^\s+Version:\s+(.+)$') { $cur.Version = $Matches[1].Trim() }
}

# ---- 3. Windows events, one pass (Backup Manager events kept separately for job status)
$bm = @(); $ev = @()
foreach ($ln in 'Application','System','Microsoft-Windows-Hyper-V-Guest-Drivers/Admin') {
    foreach ($x in @(Get-WinEvent -FilterHashtable @{ LogName=$ln; StartTime=$cutoff } -ErrorAction SilentlyContinue)) {
        $prov = [string]$x.ProviderName; $msg = [string]$x.Message
        if ($prov -eq 'Backup Manager') { $bm += $x; continue }
        if ($msg -match 'idle timeout') { continue }
        $lvl = 4; if ($x.Level) { $lvl = [int]$x.Level }
        $class = ''
        if ($prov -eq 'VSS') { $class = 'VSS' }
        elseif ($prov -eq 'volsnap') { $class = 'volsnap' }
        elseif ($prov -match 'SQLWRITER' -or $msg -match 'SqlServerWriter') { $class = 'SQL Writer' }
        elseif ($prov -match 'vmic|Hyper-V|VMTools|VMware|Veeam') { $class = 'Hypervisor/Veeam' }
        elseif ($prov -match '^(disk|Disk|Ntfs|Microsoft-Windows-Ntfs|stor\w*|vhdmp|vmscsi|iaStor\w*|volmgr)$' -and $lvl -le 3) { $class = 'Storage' }
        elseif ($prov -eq 'Microsoft-Windows-Resource-Exhaustion-Detector') { $class = 'Resources' }
        elseif ($prov -eq 'Service Control Manager' -and $msg -match 'Hyper-V|VMware|vmic|Veeam|Volume Shadow|Shadow Copy' -and -not ($x.Id -eq 7036 -and $msg -match 'Volume Shadow|Shadow Copy')) { $class = 'Service' }
        if (-not $class) { continue }
        $first = ($msg -split "`r?`n")[0]
        if ($first.Length -gt 220) { $first = $first.Substring(0,220) + '...' }
        $hr = (([regex]::Matches($msg, $hrRx) | ForEach-Object Value | Select-Object -Unique) -join ', ')
        $ev += [pscustomobject]@{ Time=$x.TimeCreated; Class=$class; Source="$ln/$prov"; Id=$x.Id; Level=$lvl; Text=$first; HR=$hr }
    }
}
$bm = @($bm | Sort-Object TimeCreated)

$jobs = @(); $openJobs = @{}
foreach ($e in $bm) {
    $m = [string]$e.Message
    if ($m -match 'Backup started for data source (\S+?)\.?\s*$') { $openJobs[$Matches[1]] = $e.TimeCreated }
    elseif ($m -match 'Backup finished for data source (\S+?) with session status (\w+)') {
        $src = $Matches[1]; $status = $Matches[2]
        $errs = 0; if ($m -match 'Errors count: (\d+)') { $errs = [int]$Matches[1] }
        $start = $openJobs[$src]; if ($openJobs.ContainsKey($src)) { $openJobs.Remove($src) }
        $dur = $null; if ($start) { $dur = R1 (($e.TimeCreated - $start).TotalMinutes) }
        $jobs += [pscustomobject]@{ Source=$src; Start=$start; End=$e.TimeCreated; Minutes=$dur; Status=$status; Errors=$errs }
    }
}

# ---- 4. Cove log (only if present): [yyyy-MM-dd HH:mm:ss.ffffff] [L|W|E] [thread] message
$cove = @(); $coveFiles = 0
if (Test-Path -LiteralPath $CoveLogPath) {
    $files = @(Get-ChildItem -LiteralPath $CoveLogPath -Recurse -File -ErrorAction SilentlyContinue |
               Where-Object { $_.LastWriteTime -ge $cutoff } | Sort-Object LastWriteTime | Select-Object -Last 100)
    $coveFiles = $files.Count
    foreach ($cf in $files) {
        foreach ($ln in @(Get-Content -LiteralPath $cf.FullName -ErrorAction SilentlyContinue)) {
            if ($ln -match '^\[(?<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\]\s+\[(?<lvl>\w)\]\s+\[(?<tid>\d+)\]\s*(?<msg>.*)$') {
                $ts = $Matches['ts']; $lvl = $Matches['lvl']; $tid = $Matches['tid']; $msg = $Matches['msg'].Trim()
                $t = Stamp $ts
                if (-not $t -or $t -lt $cutoff) { continue }
                $isJob = $msg -match '^Backup (started|finished) for data source'
                $isVss = $msg -match 'vss|timed out|Failed to finalize|0x8[0-9A-Fa-f]{7}'
                if ($isJob -or ($lvl -ne 'L' -and $isVss)) { $cove += [pscustomobject]@{ Time=$t; Level=$lvl; TID=$tid; File=$cf.Name; Msg=$msg } }
            }
        }
    }
}
$cove = @($cove | Sort-Object Time)
if ($jobs.Count -eq 0 -and $cove.Count -gt 0) {
    $open2 = @{}
    foreach ($c in $cove) {
        if ($c.Msg -match '^Backup started for data source (\S+?)\.?$') { $open2[$Matches[1]] = $c.Time }
        elseif ($c.Msg -match '^Backup finished for data source (\S+?) with session status (\w+)') {
            $src = $Matches[1]; $status = $Matches[2]
            $errs = 0; if ($c.Msg -match 'Errors count: (\d+)') { $errs = [int]$Matches[1] }
            $st = $open2[$src]; if ($open2.ContainsKey($src)) { $open2.Remove($src) }
            $dur = $null; if ($st) { $dur = R1 (($c.Time - $st).TotalMinutes) }
            $jobs += [pscustomobject]@{ Source=$src; Start=$st; End=$c.Time; Minutes=$dur; Status=$status; Errors=$errs }
        }
    }
}
$failed = @($jobs | Where-Object { $_.Status -ne 'Completed' })

# ---- 5. SQL Writer log (only if present)
$wl = @()
if (Test-Path -LiteralPath $LogPath) {
    foreach ($line in Get-Content -LiteralPath $LogPath) {
        if ($line -match '^\[(?<ts>[^,]+),\s*TID\s*(?<tid>\w+)\]\s*(?<msg>.*)$') {
            $ts = $Matches['ts']; $tid = $Matches['tid']; $msg = $Matches['msg'].Trim()
            $t = Stamp $ts
            if ($t -and $t -ge $cutoff) { $wl += [pscustomobject]@{ Time=$t; TID=$tid; Msg=$msg } }
        }
    }
}
$wl = @($wl | Sort-Object @{ Expression = { $_.Time } }, @{ Expression = {
    if ($_.Msg -match 'OnFreeze') { 0 } elseif ($_.Msg -match 'OnPostSnapshot') { 1 } elseif ($_.Msg -match 'OnThaw') { 2 } else { 1 }
} })
$q = @(); $sets = @()
foreach ($w in $wl) {
    if ($w.Msg -match 'VSS SQL BACKUP BEGIN - ID: (\w+)') { $q += [pscustomobject]@{ Begin=$w.Time; BeginId=$Matches[1] } }
    elseif ($w.Msg -match 'VSS SQL BACKUP END - ID: (\w+)') {
        $endId = $Matches[1]
        if ($q.Count -gt 0) {
            $b0 = $q[0]; $q = @($q | Select-Object -Skip 1)
            $sets += [pscustomobject]@{ Begin=$b0.Begin; BeginId=$b0.BeginId; End=$w.Time; EndId=$endId }
        }
    }
}
foreach ($b0 in $q) { $sets += [pscustomobject]@{ Begin=$b0.Begin; BeginId=$b0.BeginId; End=$null; EndId='' } }
$setRows = @(); $n = 0
foreach ($b0 in @($sets | Sort-Object Begin)) {
    $n++
    $upper = $now; if ($b0.End) { $upper = $b0.End }
    $inSet = @($wl | Where-Object { $_.Time -ge $b0.Begin -and $_.Time -le $upper })
    $fr   = @($inSet | Where-Object { $_.Msg -match 'OnFreeze' }) | Select-Object -First 1
    $thaw = @($inSet | Where-Object { $_.Msg -match 'OnThaw' }) | Select-Object -First 1
    $bc   = @($inSet | Where-Object { $_.Msg -match 'OnBackupComplete' }) | Select-Object -First 1
    $dm   = @($inSet | Where-Object { $_.Msg -match 'Database count from metadata is (\d+)' }) | Select-Object -First 1
    $dbs = ''; if ($dm -and $dm.Msg -match 'is (\d+)') { $dbs = $Matches[1] }
    $frSec = $null; if ($fr -and $thaw) { $frSec = R1 (($thaw.Time - $fr.Time).TotalSeconds) }
    $bcMin = $null; if ($bc -and $b0.End) { $bcMin = R1 (($b0.End - $bc.Time).TotalMinutes) }
    $status = 'Complete'; if (-not $b0.End) { $status = 'No END logged' }
    $setRows += [pscustomobject]@{ Set=$n; Begin=(Fmt $b0.Begin); Databases=$dbs; FreezeToThawSec=$frSec; BackupComplete=(Fmt $bc.Time); End=(Fmt $b0.End); BCtoEndMin=$bcMin; Status=$status; BcTime=$bc.Time; EndTime=$b0.End }
}

# ---- 6. Timeouts and error codes
$timeouts = @(); $seenT = @{}
foreach ($c in $cove) {
    if ($c.Msg -match 'VSS operation (\w+) timed out after (\d+) ms') {
        $op = $Matches[1]; $ms = [int64]$Matches[2]
        $key = $op + '|' + $ms + '|' + $c.Time.ToString('yyyyMMddHHmmss')
        if ($seenT.ContainsKey($key)) { continue }
        $seenT[$key] = $true
        $timeouts += [pscustomobject]@{ Time=$c.Time; Operation=$op; Ms=$ms; Minutes=(R1 ($ms/60000)); TimerStart=$c.Time.AddMilliseconds(0 - $ms); File=$c.File; Line=$c.Msg }
    }
}
$errRows = @()
foreach ($c in $cove) { foreach ($h in @([regex]::Matches($c.Msg, $hrRx) | ForEach-Object Value | Select-Object -Unique)) { $errRows += [pscustomobject]@{ Time=$c.Time; Code=$h; Source=('Cove ' + $c.File); Text=$c.Msg } } }
foreach ($x in $ev)   { foreach ($h in @($x.HR -split ', ' | Where-Object { $_ })) { $errRows += [pscustomobject]@{ Time=$x.Time; Code=$h; Source=$x.Source; Text=$x.Text } } }
foreach ($w in $wl)   { foreach ($h in @([regex]::Matches($w.Msg, $hrRx) | ForEach-Object Value | Select-Object -Unique)) { $errRows += [pscustomobject]@{ Time=$w.Time; Code=$h; Source='SqlWriterLogger'; Text=$w.Msg } } }
$errView = @()
foreach ($g in @($errRows | Sort-Object Time | Group-Object { $_.Code + '|' + $_.Source + '|' + $_.Time.ToString('yyyyMMddHHmmss') })) {
    $first = $g.Group[0]
    $meaning = 'See log text; no lookup entry.'
    if ($hrMeaning.ContainsKey($first.Code)) { $meaning = $hrMeaning[$first.Code] }
    $errView += [pscustomobject]@{ Time=(Fmt $first.Time); Code=$first.Code; Meaning=$meaning; Source=$first.Source; Count=$g.Count; Text=$first.Text; TimeRaw=$first.Time }
}

# ---- 7. Failure window: -FailureTime, else latest failed backup job, else latest VSS/volsnap error
$anchored = $false; $ft = $null; $anchorNote = ''
if ($ftParam) {
    $ft = $ftParam; $anchored = $true; $anchorNote = 'Failure time supplied.'
} elseif ($failed.Count -gt 0) {
    $ft = ($failed | Sort-Object End -Descending | Select-Object -First 1).End; $anchored = $true
    $anchorNote = 'Window centered on the latest failed backup job end (' + (Fmt $ft) + '). Use -FailureTime to override.'
} else {
    $cand = @($ev | Where-Object { ($_.Class -in 'VSS','volsnap') -and $_.Level -le 3 } | Sort-Object Time -Descending | Select-Object -First 1)
    $vssErr = @($win | Where-Object { $_.Class -eq 'VSS' -and $_.Level -le 3 })
    if ($cand.Count -gt 0) { $ft = $cand[0].Time; $anchored = $true; $anchorNote = 'Window centered on the latest VSS/volsnap error in the guest (' + (Fmt $ft) + '). Use -FailureTime to override.' }
    else { $anchorNote = "No failed backup job or VSS/volsnap error found in the last $LastHours h. Showing the whole period; use -FailureTime to focus." }
}
if ($anchored) { $wS = $ft.AddMinutes(0 - $WindowMinutes); $wE = $ft.AddMinutes($WindowMinutes) } else { $wS = $cutoff; $wE = $now }
$win = @($ev | Where-Object { $_.Time -ge $wS -and $_.Time -le $wE } | Sort-Object Time)

# Veeam guest-side logs (only read if the folders exist)
$vl = @()
foreach ($p in $ExtraLogPath) {
    if (-not (Test-Path -LiteralPath $p)) { continue }
    foreach ($f in @(Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $wS } | Select-Object -First 60)) {
        foreach ($ln in @(Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue)) {
            if ($ln -notmatch 'freez(e|ing)(?!Writer)|thaw|VSSControl|wait timeout') { continue }
            $t = $null
            if ($ln -match '\[(\d{2})\.(\d{2})\.(\d{4}) (\d{2}:\d{2}:\d{2})') {
                $t = Stamp ($Matches[3] + '-' + $Matches[2] + '-' + $Matches[1] + ' ' + $Matches[4])
            } elseif ($ln -match '(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})') {
                $t = Stamp $Matches[1]
            }
            if ($t -and $t -ge $wS -and $t -le $wE) { $vl += [pscustomobject]@{ Time=$t; File=$f.Name; Text=(($ln -replace '^\[\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}:\d{2}\.\d+\]\s*','').Trim()) } }
        }
    }
}

# ---- 8. Backup application root cause (per failed job)
$rc = @(); $next = @(); $tlCove = @(); $timeCheck = ''
foreach ($f in $failed) {
    $base = $f.Start; if (-not $base) { $base = $f.End.AddMinutes(-30) }
    $jS = $base.AddMinutes(-1); $jE = $f.End.AddMinutes(1)
    $cf = @($cove | Where-Object { $_.Msg -match ('Backup finished for data source ' + [regex]::Escape($f.Source)) }) | Select-Object -Last 1
    if ($cf) {
        $diff = AbsV (($cf.Time - $f.End).TotalSeconds)
        if ($diff -le 5) { $timeCheck = 'Cove log and event log agree for ' + $f.Source + ' finish (difference ' + (R1 $diff) + ' s). All times local.' }
        else { $timeCheck = 'WARNING: Cove log and event log differ by ' + (R1 ($diff/60)) + ' min for ' + $f.Source + ' finish. Cove times may not be local.' }
    }
    foreach ($t in @($timeouts | Where-Object { $_.Time -ge $jS -and $_.Time -le $jE })) {
        $rc += "Cause: $($t.Line) logged $(Fmt $t.Time) in $($t.File). Limit $($t.Ms) ms ($($t.Minutes) min)."
        $rc += "Timer start (timeout time minus limit): $(Fmt $t.TimerStart)."
        $tlCove += [pscustomobject]@{ TimeRaw=$t.TimerStart; Basis='computed'; Source='Timeout - limit'; Event="BackupComplete timer started (timeout time minus $($t.Ms) ms)" }
        $match = @($setRows | Where-Object { $_.BcTime -and (AbsV (($_.BcTime - $t.TimerStart).TotalSeconds)) -le 120 }) | Select-Object -First 1
        if ($match) {
            $delta = [int64](($match.BcTime - $t.TimerStart).TotalSeconds)
            $rc += "Verified: SQL Writer set $($match.Set) logged OnBackupComplete at $($match.BackupComplete), $delta s after the computed timer start."
            if ($match.EndTime) {
                $late = R1 (($match.EndTime - $t.Time).TotalMinutes)
                $rc += "SQL Writer set $($match.Set) END at $($match.End): $($match.BCtoEndMin) min after OnBackupComplete, $late min after Cove timed out."
                $next += "Find what delayed SQL Writer BackupComplete between $($match.BackupComplete) and $($match.End): SQL Server ERRORLOG, blocking and long-running sessions, and backup history (msdb.dbo.backupset)."
            } else {
                $rc += "SQL Writer set $($match.Set) has no END logged."
                $next += 'Check whether SQL Server is still processing BackupComplete (sys.dm_exec_requests) and review the SQL Server ERRORLOG.'
            }
        } elseif ($wl.Count -gt 0) { $rc += 'No SQL Writer OnBackupComplete found within 2 min of the computed timer start.' }
    }
    foreach ($c in @($cove | Where-Object { $_.Time -ge $jS -and $_.Time -le $jE -and $_.Msg -match 'occurred during backup/restore of node' })) {
        if ($c.Msg -match 'Error "(?<text>.*?)" \(Shared:(?<code>\d+)\) occurred during backup/restore of node "(?<node>.*?)" in session #(?<sess>\d+)') {
            if ($Matches['node']) { $rc += "Node: $($Matches['node']) (session #$($Matches['sess']))."; $next += "Review the database and file named in the failing node: $($Matches['node'])." }
        }
    }
    foreach ($e in @($errView | Where-Object { $_.TimeRaw -ge $jS -and $_.TimeRaw -le $jE -and $_.Source -like 'Cove*' })) {
        $first = @($timeouts | Where-Object { $_.Time -ge $jS -and $_.Time -le $jE }) | Select-Object -First 1
        if ($first) { $rc += "Follow-on error: $($e.Code) logged $(R1 (($e.TimeRaw - $first.Time).TotalSeconds)) s after the timeout. $($e.Meaning)" }
        else { $rc += "Error: $($e.Code) at $($e.Time). $($e.Meaning)" }
    }
    foreach ($c in @($cove | Where-Object { $_.Time -ge $jS -and $_.Time -le $jE })) {
        $tlCove += [pscustomobject]@{ TimeRaw=$c.Time; Basis='Cove log (local)'; Source=$c.File; Event=$c.Msg }
    }
    $tlEnd = $jE
    foreach ($sr in $setRows) { if ($sr.EndTime -and $sr.BcTime -and $sr.BcTime -ge $jS -and $sr.BcTime -le $jE -and $sr.EndTime -gt $tlEnd) { $tlEnd = $sr.EndTime.AddMinutes(1) } }
    foreach ($w in @($wl | Where-Object { $_.Time -ge $jS -and $_.Time -le $tlEnd -and $_.Msg -match 'BACKUP BEGIN|OnFreeze|OnThaw|OnPostSnapshot|OnBackupComplete|BACKUP END' })) {
        $tlCove += [pscustomobject]@{ TimeRaw=$w.Time; Basis='writer log (local)'; Source=('SQL Writer TID ' + $w.TID); Event=$w.Msg }
    }
}
if ($failed.Count -gt 0 -and $rc.Count -eq 0) { $rc += 'No timeout or error code was found in the backup application or SQL Writer logs for the failed job.' }
if ($failed.Count -gt 0 -and $next.Count -eq 0) { $next += 'Review the backup application log around the job finish time for the first error.' }

# ---- 9. Guest findings
$fd = @()
foreach ($f in $failed) { $fd += [pscustomobject]@{ Priority='High'; Area='Backup job'; Finding="$($f.Source) finished $(Fmt $f.End) with status $($f.Status), errors $($f.Errors)."; Action='See Backup Application Root Cause below.' } }
foreach ($w in $writers) {
    if ($w.State -notmatch 'Stable' -or ($w.LastError -and $w.LastError -notmatch 'No error')) {
        $fd += [pscustomobject]@{ Priority='High'; Area='VSS writer'; Finding="Writer '$($w.Name)' is $($w.State); last error: $($w.LastError) (state now, not necessarily at failure time)."; Action='Identify the application behind the writer, restart its service, then rerun the backup.' }
    }
}
$winErr = @($errView | Where-Object { $_.TimeRaw -ge $wS -and $_.TimeRaw -le $wE })
foreach ($g in @($winErr | Group-Object Code)) {
    $f1 = $g.Group[0]
    $fd += [pscustomobject]@{ Priority='High'; Area='Error code'; Finding="$($g.Name) seen $($g.Count) time(s) in the window, first at $($f1.Time). $($f1.Meaning)"; Action='If it follows an earlier error, treat the earliest error in the window as the cause.' }
}
$vssErr = @($win | Where-Object { $_.Class -eq 'VSS' -and $_.Level -le 2 })
if ($vssErr.Count -gt 0) { $fd += [pscustomobject]@{ Priority='High'; Area='VSS events'; Finding="$($vssErr.Count) VSS error event(s) in the window. First: Id $($vssErr[0].Id) at $(Fmt $vssErr[0].Time): $($vssErr[0].Text)"; Action='Read the event text; it names the writer, provider, or volume involved.' } }
$vsn = @($win | Where-Object { $_.Class -eq 'volsnap' })
if ($vsn.Count -gt 0) { $fd += [pscustomobject]@{ Priority='High'; Area='Snapshot driver (volsnap)'; Finding="$($vsn.Count) volsnap event(s) in the window. First: Id $($vsn[0].Id) at $(Fmt $vsn[0].Time): $($vsn[0].Text)"; Action='volsnap events point at snapshot storage or I/O trouble in the guest; check disk health and free space.' } }
$sqe = @($win | Where-Object { $_.Class -eq 'SQL Writer' -and $_.Level -le 3 })
if ($sqe.Count -gt 0) { $fd += [pscustomobject]@{ Priority='High'; Area='SQL Writer events'; Finding="$($sqe.Count) SQL Writer warning/error event(s) in the window. First at $(Fmt $sqe[0].Time): $($sqe[0].Text)"; Action='Check the SQL Server ERRORLOG for the same time.' } }
$sto = @($win | Where-Object { $_.Class -eq 'Storage' })
if ($sto.Count -gt 0) { $fd += [pscustomobject]@{ Priority='High'; Area='Storage'; Finding="$($sto.Count) disk or file system warning/error event(s) in the window. First: $($sto[0].Source) Id $($sto[0].Id) at $(Fmt $sto[0].Time)."; Action='I/O stalls in the guest can delay freeze and thaw past the 60 s limit; check the datastore and disk latency.' } }
$svcEv = @($win | Where-Object { $_.Class -eq 'Service' })
if ($svcEv.Count -gt 0) { $fd += [pscustomobject]@{ Priority='Medium'; Area='Services'; Finding="$($svcEv.Count) service event(s) for VSS, hypervisor tools, or Veeam in the window. First: $(Fmt $svcEv[0].Time): $($svcEv[0].Text)"; Action='Confirm the service was not stopped or timed out during the backup.' } }
$res = @($win | Where-Object { $_.Class -eq 'Resources' })
if ($res.Count -gt 0) { $fd += [pscustomobject]@{ Priority='Medium'; Area='Resources'; Finding="Resource exhaustion warning at $(Fmt $res[0].Time): $($res[0].Text)"; Action='Memory pressure in the guest can slow the freeze; review guest memory sizing.' } }
$hvEv = @($win | Where-Object { $_.Class -eq 'Hypervisor/Veeam' -and $_.Level -le 3 })
if ($hvEv.Count -gt 0) { $fd += [pscustomobject]@{ Priority='Medium'; Area='Hypervisor tools'; Finding="$($hvEv.Count) hypervisor tools or integration warning/error event(s). First: $(Fmt $hvEv[0].Time): $($hvEv[0].Text)"; Action='Check VMware Tools or Hyper-V integration services health in the guest.' } }
if ($vl.Count -gt 0) { $fd += [pscustomobject]@{ Priority='Medium'; Area='Veeam guest logs'; Finding="$($vl.Count) freeze/thaw line(s) found in Veeam logs on this guest within the window."; Action='See the Veeam guest log lines table.' } }
if ($hv -eq 'VMware') {
    $t3 = $svcRows | Where-Object { $_.Service -eq 'VMTools' }
    if (-not $t3 -or $t3.Status -ne 'Running') { $fd += [pscustomobject]@{ Priority='High'; Area='Hypervisor tools'; Finding='VMware Tools service is not running; guest freeze over the hypervisor API cannot work.'; Action='Start VMware Tools and confirm it stays running.' } }
}
if ($hv -eq 'Hyper-V') {
    $t3 = $svcRows | Where-Object { $_.Service -eq 'vmicvss' }
    if (-not $t3 -or $t3.Status -ne 'Running') { $fd += [pscustomobject]@{ Priority='High'; Area='Hypervisor tools'; Finding='Hyper-V Volume Shadow Copy Requestor (vmicvss) is not running.'; Action='Start the service and enable the Backup (volume snapshot) integration service on the host.' } }
}
foreach ($p in @($providers | Where-Object { $_.Name -notmatch 'Microsoft' })) {
    $fd += [pscustomobject]@{ Priority='Medium'; Area='VSS provider'; Finding="Non-Microsoft VSS provider installed: $($p.Name) ($($p.Type), $($p.Version))."; Action='Third-party or hypervisor snapshot providers can add latency inside the freeze window; check its logs.' }
}
foreach ($v in @($vols | Where-Object { $null -ne $_.FreePct -and $_.FreePct -lt 10 })) {
    $fd += [pscustomobject]@{ Priority='Medium'; Area='Disk space'; Finding="Volume $($v.Drive) has only $($v.FreePct)% free ($($v.FreeGB) GB)."; Action='Low free space can break snapshot creation; free space on the volume.' }
}

$high = @($fd | Where-Object { $_.Priority -eq 'High' }).Count
if ($failed.Count -gt 0) { $verdict = 'FAILED BACKUP FOUND'; $vs = '' }
elseif ($high -gt 0)     { $verdict = 'GUEST-SIDE EVIDENCE FOUND'; $vs = '' }
else {
    $verdict = 'NO FAULT RECORDED IN GUEST'; $vs = 'background:#fff4e5;color:#b35c00'
    $fd += [pscustomobject]@{ Priority='Info'; Area='Conclusion'; Finding='The guest logged no VSS, snapshot driver, storage, or writer fault in the window. Per Veeam KB1377 the freeze limit is 60 s and is not configurable; the wait covers freeze verification, the hypervisor snapshot request, snapshot creation on the host, and the thaw request.'; Action='Check snapshot creation time on the hypervisor or datastore at the failure time and the Veeam-to-guest connection path (guest interaction proxy, network or hypervisor API). Review the Veeam job log on the backup server for the same timestamp.' }
}
$fdSorted = @($fd | Sort-Object @{ Expression = { switch ($_.Priority) { 'High' {0} 'Medium' {1} default {2} } } })

# ---- 10. Report
$tlAll = @()
foreach ($e in $win) { $tlAll += [pscustomobject]@{ TimeRaw=$e.Time; Basis=('event log [' + $e.Class + ']'); Source=$e.Source; Event=('Id ' + $e.Id + ': ' + $e.Text) } }
foreach ($r in $tlCove) { $tlAll += $r }
$tlRows = @()
foreach ($g in @($tlAll | Where-Object { $_.TimeRaw } | Sort-Object TimeRaw | Group-Object { $_.TimeRaw.ToString('yyyyMMddHHmmss') + '|' + $_.Event } | Select-Object -Last 150)) {
    $r = $g.Group[0]
    $tlRows += [pscustomobject]@{ Time=(Fmt $r.TimeRaw); Basis=$r.Basis; Source=$r.Source; Event=$r.Event }
}
$vlRows = @()
foreach ($v in @($vl | Sort-Object Time | Select-Object -First 40)) { $vlRows += [pscustomobject]@{ Time=(Fmt $v.Time); File=$v.File; Text=$v.Text } }
$hvInfo = "Hypervisor: $hv | OS: $($os.Caption) $($os.BuildNumber) | Last boot: $(Fmt $os.LastBootUpTime)"
$bcValue = 'not logged in the scanned logs'
if ($timeouts.Count -gt 0) { $bcValue = "$($timeouts[0].Ms) ms ($($timeouts[0].Minutes) min), logged by Cove" }

$backupHtml = ''
if ($failed.Count -gt 0) {
    $rcHtml = ''; foreach ($r in $rc) { $rcHtml += ('<li>' + (Enc $r) + '</li>') }
    $nextHtml = ''; foreach ($r in @($next | Select-Object -Unique)) { $nextHtml += ('<li>' + (Enc $r) + '</li>') }
    $backupHtml = '<h2>Failed Backup Jobs</h2>' + (Tbl $failed @('Source','Start','End','Minutes','Status','Errors')) +
                  '<h2>Backup Application Root Cause</h2><p class="note">Time check: ' + (Enc $timeCheck) + '</p><ul>' + $rcHtml + '</ul>' +
                  '<h2>Next Steps</h2><ul>' + $nextHtml + '</ul>'
}
$sqlHtml = ''
if ($setRows.Count -gt 0) { $sqlHtml = '<h2>SQL Writer Snapshot Sets</h2>' + (Tbl $setRows @('Set','Begin','Databases','FreezeToThawSec','BackupComplete','End','BCtoEndMin','Status')) }

$css = @'
body{font-family:Segoe UI,Tahoma,sans-serif;margin:24px;color:#222;background:#f5f7fa}
h1{color:#0a4f8a;margin-bottom:4px} h2{color:#0a4f8a;border-bottom:2px solid #0078d4;padding-bottom:4px;margin-top:24px}
table{border-collapse:collapse;width:100%;font-size:12px;background:#fff;margin-bottom:12px}
th{background:#0078d4;color:#fff;text-align:left;padding:6px} td{border-bottom:1px solid #ddd;padding:5px;vertical-align:top}
.verdict{font-size:18px;font-weight:bold;padding:10px;border-radius:4px;background:#fde7e9;color:#b00020}
.note{color:#555;font-size:12px} .none{color:#666;font-style:italic}
'@

$html = @"
<!DOCTYPE html><html><head><meta charset='UTF-8'><title>VSS Analysis</title><style>$css</style></head><body>
<h1>VSS / Backup Failure Analysis</h1>
<p class="note">Host: $(Enc $env:COMPUTERNAME) | Generated: $(Enc (Fmt $now)) | Server time zone: $(Enc $tzName) | All times shown in US Eastern, 12-hour | Searched: last $LastHours h | $(Enc $hvInfo)</p>
<p class="note">Window: $(Enc (Fmt $wS)) to $(Enc (Fmt $wE)). $(Enc $anchorNote) Cove log files scanned: $coveFiles. SQL Writer log lines: $($wl.Count).</p>
<div class="verdict" style="$vs">$(Enc $verdict)</div>
<h2>Findings</h2>
$(Tbl $fdSorted @('Priority','Area','Finding','Action'))
$backupHtml
<h2>Error Codes (all sources, searched period)</h2>
$(Tbl $errView @('Time','Code','Meaning','Source','Count','Text'))
$sqlHtml
<h2>Timeline (window)</h2>
$(Tbl $tlRows @('Time','Basis','Source','Event'))
<h2>Veeam Guest Log Lines</h2>
$(Tbl $vlRows @('Time','File','Text'))
<h2>VSS Writers (current state)</h2>
$(Tbl $writers @('Name','State','LastError'))
<h2>VSS Providers</h2>
$(Tbl $providers @('Name','Type','Version'))
<h2>Services And Volumes</h2>
$(Tbl $svcRows @('Service','Status','StartType'))
$(Tbl $vols @('Drive','SizeGB','FreeGB','FreePct'))
<h2>Reference</h2>
<table><tr><th>Item</th><th>Detail</th><th>Source</th></tr>
<tr><td>Freeze to thaw limit</td><td>60 seconds (20 for Exchange); not configurable. Freeze verification, snapshot request, snapshot creation, and thaw must all fit inside it.</td><td>Veeam KB1377</td></tr>
<tr><td>Freeze to Thaw (VSS default)</td><td>60 seconds default; writers can override. An Abort is generated if exceeded.</td><td>Microsoft Learn, CVssWriter::OnFreeze</td></tr>
<tr><td>BackupComplete</td><td>No default found in the Microsoft Learn pages reviewed. Value in this environment: $(Enc $bcValue).</td><td>Cove log</td></tr>
<tr><td>Guest connection path</td><td>Veeam users report on the Veeam forum that after v13 some VMware jobs using the hypervisor API (VIX) fail with this error, and that the backup-server registry value InverseVssProtocolOrder and guest port 6173 access made a difference. Not official guidance; confirm with Veeam before changing.</td><td>Veeam R&D Forums</td></tr>
</table>
</body></html>
"@

if (-not (Test-Path -LiteralPath $ReportDir)) { New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null }
$out = Join-Path $ReportDir ($env:COMPUTERNAME + '_VSS_Analysis_Report.html')
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
$html | Out-File -FilePath $out -Encoding UTF8

Write-Host "VERDICT: $verdict"
Write-Host $anchorNote
foreach ($f in $failed) { Write-Host "Failed: $($f.Source) ended $($f.End) (status $($f.Status), errors $($f.Errors))" -ForegroundColor Red }
foreach ($r in $rc) { Write-Host $r }
foreach ($x in @($fdSorted | Select-Object -First 5)) { Write-Host "[$($x.Priority)] $($x.Area): $($x.Finding)" }
Write-Host "Report: $out" -ForegroundColor Green