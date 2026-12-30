#Requires -RunAsAdministrator
<#
.SYNOPSIS
  VSS / backup failure analysis. Builds an HTML report. Windows PowerShell 5.1+, Constrained Language Mode friendly.
  Written in part by AI. Review and test before using in production.

.PARAMETERS
  -FailureTime '12/29/2026 6:15 PM'   Time of the failure or hang (quote it). If omitted, the latest failed backup
                                      job, else the latest VSS/volsnap error, is used as the center of the window.
  -WindowMinutes 15                   Minutes before and after FailureTime to show. Default 30.
  -LastHours 72                       How far back to read logs.
  -SkipWriters                        Do not run 'vssadmin list writers'.
  -WriterTimeoutSec 30                Max wait for 'vssadmin list writers' before it is killed.
  -ReportDir <path>                   Output folder.

.EXAMPLE
  .\Get-VSSFail.ps1 -FailureTime '12/29/2026 6:15 PM' -WindowMinutes 15
#>
[CmdletBinding(PositionalBinding=$false)]
param(
    [int]$LastHours = 72,
    [string]$FailureTime = '',
    [int]$WindowMinutes = 30,
    [switch]$SkipWriters,
    [int]$WriterTimeoutSec = 30,
    [int]$ProviderTimeoutSec = 20,
    [string]$ReportDir = $(if ($PSScriptRoot) { Join-Path $PSScriptRoot 'Report' } else { 'C:\Temp\Get-VSSFail\Report' })
)

# =====================================================================
# CONFIGURATION - edit or add things here, not in the code below
# =====================================================================
# --- Paths
$SqlWriterLogPath   = 'C:\Program Files\Microsoft SQL Server\90\Shared\SqlWriterLogger.txt'
$CoveLogPath        = 'C:\ProgramData\MXB\Backup Manager\logs'
$VeeamLogPaths      = @('C:\ProgramData\Veeam\Backup', 'C:\ProgramData\Veeam\Logs')
$ProfileListKey     = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
# --- Veeam detection (any one match = Veeam installed)
$VeeamServiceFilter = 'Veeam*'
$VeeamRegKey        = 'HKLM:\SOFTWARE\Veeam'
# --- Event logs and providers
$EventLogsToScan    = @('Application','System','Microsoft-Windows-Hyper-V-Guest-Drivers/Admin')
$BackupMgrProvider  = 'Backup Manager'            # Cove event source
$EsentProvider      = 'ESENT'
$DirServiceLog      = 'Directory Service'
$ProfileSvcProvider = 'Microsoft-Windows-User Profiles Service'
# --- ESENT event IDs of interest (lsass shadow copy / recovery)
$EsentIds           = 102,103,216,300,551,635,901,2001,2003,2005,2006
$EsentOpenId        = 102      # instance started
$EsentStopId        = 103      # instance stopped
$EsentSnapPathId    = 216      # database location change
$EsentFlushFailIds  = 551,635  # flush / flush map failures
$EsentFlushFailRx   = '1032|write protected'
$SnapshotPathRx     = 'HarddiskVolumeShadowCopy'
$SnapshotMatchSec   = 5
# --- VSS event of interest
$VssBakEventId      = 8193
# --- Services to list
$ServicesToCheck    = @('VSS','swprv','VMTools','vmicvss','vmicheartbeat','SQLWriter')
$DcServicesToCheck  = @('NTDS','ADSync','DFSR','Netlogon','KDC','DNS')
# --- Classification regexes
$HypervisorRx       = 'vmic|Hyper-V|VMTools|VMware|Veeam'
$StorageProviderRx  = '^(disk|Disk|Ntfs|Microsoft-Windows-Ntfs|stor\w*|vhdmp|vmscsi|iaStor\w*|volmgr)$'
$ServiceMsgRx       = 'Hyper-V|VMware|vmic|Veeam|Volume Shadow|Shadow Copy'
$VeeamLineRx        = 'freez(e|ing)(?!Writer)|thaw|VSSControl|wait timeout'
$CoveLineRx         = 'vss|timed out|Failed to finalize|0x8[0-9A-Fa-f]{7}'
$HrRx               = '0x8[0-9A-Fa-f]{7}'
# --- Limits
$MaxCoveFiles       = 100
$MaxVeeamFiles      = 60
$MaxVeeamRows       = 40
$LowDiskPct         = 10
$TextMaxLen         = 300
# --- Error code meanings (add more here)
$hrMeaning = @{
    '0x80042301' = 'VSS_E_BAD_STATE: incorrect object state; usually a follow-on error.'
    '0x800423F2' = 'VSS_E_WRITERERROR_TIMEOUT: a writer did not respond in time.'
    '0x80042302' = 'VSS_E_OBJECT_NOT_FOUND: shadow copy or object not found.'
    '0x8004230F' = 'The shadow copy provider had an unexpected error.'
    '0x80042409' = 'Writer status not available; writer may have hit its session limit.'
    '0x80070005' = 'E_ACCESSDENIED: permission problem.'
    '0x80070539' = 'ERROR_INVALID_SID: invalid security ID structure (for example a .bak ProfileList key).'
}
# --- Reference notes shown at the bottom of the report: Item, Detail, Source
$ReferenceRows = @(
    [pscustomobject]@{ Item='Veeam freeze to thaw limit'; Detail='60 s (20 s for Exchange); not configurable.'; Source='Veeam KB1377' }
    [pscustomobject]@{ Item='VSS freeze to thaw'; Detail='60 s default; writers can override.'; Source='Microsoft Learn, CVssWriter::OnFreeze' }
    [pscustomobject]@{ Item='.bak ProfileList key'; Detail='A ProfileList key ending in .bak makes VSS event 8193 (ConvertStringSidToSid, 0x80070539) fail.'; Source='Observed on DC2019' }
)
# --- Report styling
$ReportCss = @'
body{font-family:Segoe UI,Tahoma,sans-serif;margin:0;color:#222;background:#f5f7fa}
.wrap{max-width:1100px;margin:0 auto;padding:20px}
h1{color:#0a4f8a;margin:0 0 4px;font-size:22px} h2{color:#0a4f8a;font-size:16px;margin:18px 0 6px}
table{border-collapse:collapse;width:100%;font-size:12px;background:#fff;margin:6px 0 10px}
th{background:#e8eef5;color:#0a4f8a;text-align:left;padding:5px} td{border-bottom:1px solid #eee;padding:4px 5px;vertical-align:top;word-break:break-word} .tl td:nth-child(1),.tl td:nth-child(3){white-space:nowrap} table{table-layout:auto} td,th{min-width:0}
details{background:#fff;border:1px solid #dde3ea;border-radius:4px;margin:8px 0;padding:0 10px}
summary{cursor:pointer;font-weight:600;color:#0a4f8a;padding:8px 0}
.verdict{font-size:16px;font-weight:bold;padding:8px 12px;border-radius:4px;background:#fde7e9;color:#b00020}
.summary{margin:6px 0;font-size:13px} .note{color:#666;font-size:11px} .none{color:#666;font-style:italic}
'@
# =====================================================================
# END CONFIGURATION
# =====================================================================

$now    = Get-Date
$cutoff = $now.AddHours(-$LastHours)
$tzName = 'local'
try { $tzName = (Get-TimeZone).StandardName } catch { $tzName = 'local' }

# ---- Helpers
function Enc($s) {
    $t = [string]$s
    $t = $t -replace '&', '&amp;'
    $t = $t -replace '<', '&lt;'
    $t = $t -replace '>', '&gt;'
    $t = $t -replace '"', '&quot;'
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
    $dstStart = (SundayOnOrAfter $y 3 8).AddHours(7)
    $dstEnd   = (SundayOnOrAfter $y 11 1).AddHours(6)
    $off = -5
    if ($u -ge $dstStart -and $u -lt $dstEnd) { $off = -4 }
    return $u.AddHours($off)
}
function Fmt($t) { if ($t) { return (ToEastern $t).ToString('yyyy-MM-dd hh:mm:ss.fff tt') } return '' }
function Stamp($s) { try { return [datetime]([string]$s) } catch { return $null } }
function R1($x) { if ($null -eq $x) { return $null } return ([double]([int64]([double]$x * 10))) / 10 }
function AbsV($x) { if ($x -lt 0) { return (0 - $x) } return $x }
function Short($s, $n) { $t = ([string]$s -replace '\s+',' ').Trim(); if ($t.Length -gt $n) { return $t.Substring(0,$n) + '...' } return $t }
function Tbl($items, [string[]]$props, [string]$cls = '') {
    $rows = @()
    foreach ($i in $items) {
        $cells = @()
        foreach ($p in $props) { $cells += ('<td>' + (Enc ([string]$i.$p)) + '</td>') }
        $rows += ('<tr>' + ($cells -join '') + '</tr>')
    }
    if ($rows.Count -eq 0) { return '<p class="none">None found.</p>' }
    $head = ''
    foreach ($p in $props) { $head += ('<th>' + (Enc $p) + '</th>') }
    return ('<table class="' + $cls + '"><tr>' + $head + '</tr>' + ($rows -join '') + '</table>')
}
# Runs vssadmin as a child process. Never waits longer than $Sec; kills it if still running.
function Invoke-TimedVss([string]$VssArgs, [int]$Sec) {
    $f = Join-Path $env:TEMP ('vss_' + [guid]::NewGuid().ToString('N') + '.txt')
    $lines = @(); $done = $false; $killed = ''
    try {
        $p = Start-Process -FilePath 'vssadmin.exe' -ArgumentList $VssArgs -WindowStyle Hidden -PassThru -RedirectStandardOutput $f
        $null = Wait-Process -Id $p.Id -Timeout $Sec -ErrorAction SilentlyContinue
        $p.Refresh()
        $done = $p.HasExited
        if (-not $done) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 500
            $p.Refresh()
            if (-not $p.HasExited) {
                try { & taskkill.exe /PID $p.Id /T /F 2>&1 | Out-Null } catch { }
                Start-Sleep -Milliseconds 500
                $p.Refresh()
            }
            if ($p.HasExited) { $killed = 'killed' } else { $killed = 'could not be killed (kernel wait); continuing' }
        }
    } catch { $killed = 'error starting vssadmin' }
    try { if (Test-Path -LiteralPath $f) { $lines = @(Get-Content -LiteralPath $f -ErrorAction SilentlyContinue) } } catch { }
    try { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } } catch { }
    return [pscustomobject]@{ Done=$done; Lines=$lines; Killed=$killed }
}

$ftParam = $null
if ($FailureTime) { $ftParam = Stamp $FailureTime }
if ($FailureTime -and -not $ftParam) { throw "Cannot read -FailureTime '$FailureTime'. Use quotes, for example '12/20/2026 8:00 PM'." }

# ---- 1. Environment
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$isDC = ($cs.DomainRole -ge 4)
$hv = 'Physical or unknown'
if ($cs.Manufacturer -match 'VMware') { $hv = 'VMware' }
elseif ($cs.Manufacturer -match 'Microsoft' -and $cs.Model -match 'Virtual Machine') { $hv = 'Hyper-V' }
elseif ($cs.Model -match 'KVM|QEMU|VirtualBox|Xen') { $hv = $cs.Model }

$veeamSvc = @(Get-Service -Name $VeeamServiceFilter -ErrorAction SilentlyContinue)
$veeamReg = $false; try { $veeamReg = Test-Path -LiteralPath $VeeamRegKey } catch { }
$veeamLogs = @(); foreach ($p in $VeeamLogPaths) { if (Test-Path -LiteralPath $p) { $veeamLogs += $p } }
$VeeamInstalled = ($veeamSvc.Count -gt 0 -or $veeamReg -or $veeamLogs.Count -gt 0)

$svcNames = @($ServicesToCheck)
if ($isDC) { $svcNames += $DcServicesToCheck }
foreach ($s in $veeamSvc) { $svcNames += $s.Name }
$svcRows = @()
foreach ($n in ($svcNames | Select-Object -Unique)) {
    $s = Get-Service -Name $n -ErrorAction SilentlyContinue
    if ($s) { $svcRows += [pscustomobject]@{ Service=$n; Status=[string]$s.Status; StartType=[string]$s.StartType } }
}
$vols = @()
foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) {
    $pct = $null; if ($d.Size) { $pct = R1 (100 * $d.FreeSpace / $d.Size) }
    $vols += [pscustomobject]@{ Drive=$d.DeviceID; SizeGB=(R1 ($d.Size/1GB)); FreeGB=(R1 ($d.FreeSpace/1GB)); FreePct=$pct }
}

# ---- 2. VSS writers and providers (time limited)
$writers = @(); $writerNote = 'Writer listing skipped (-SkipWriters). Writer state is inferred from events.'
if (-not $SkipWriters) {
    $wr = Invoke-TimedVss 'list writers' $WriterTimeoutSec
    $cur = $null
    foreach ($l in $wr.Lines) {
        $t2 = [string]$l
        if ($t2 -match "^Writer name:\s+'(.+)'") { $cur = [pscustomobject]@{ Name=$Matches[1]; State=''; LastError='' }; $writers += $cur }
        elseif ($cur -and $t2 -match '^\s+State:\s+(.+)$') { $cur.State = $Matches[1].Trim() }
        elseif ($cur -and $t2 -match '^\s+Last error:\s+(.+)$') { $cur.LastError = $Matches[1].Trim() }
    }
    if ($wr.Done) { $writerNote = 'Writer listing completed (' + $writers.Count + ' writers).' }
    else {
        $lastW = ''; if ($writers.Count -gt 0) { $lastW = $writers[$writers.Count-1].Name }
        $writerNote = "list writers DID NOT RETURN in $WriterTimeoutSec s (process $($wr.Killed)). Last writer printed: '$lastW'. The next writer in the system list is the suspect; on a DC suspect the NTDS writer."
    }
}
$providers = @(); $cur = $null
$pr = Invoke-TimedVss 'list providers' $ProviderTimeoutSec
if (-not $pr.Done) { $writerNote += " list providers did not return in $ProviderTimeoutSec s: VSS itself is not answering." }
foreach ($l in $pr.Lines) {
    $t2 = [string]$l
    if ($t2 -match "^Provider name:\s+'(.+)'") { $cur = [pscustomobject]@{ Name=$Matches[1]; Type=''; Version='' }; $providers += $cur }
    elseif ($cur -and $t2 -match '^\s+Provider type:\s+(.+)$') { $cur.Type = $Matches[1].Trim() }
    elseif ($cur -and $t2 -match '^\s+Version:\s+(.+)$') { $cur.Version = $Matches[1].Trim() }
}

# ---- 3. Windows events
$bm = @(); $ev = @()
foreach ($ln in $EventLogsToScan) {
    foreach ($x in @(Get-WinEvent -FilterHashtable @{ LogName=$ln; StartTime=$cutoff } -ErrorAction SilentlyContinue)) {
        $prov = [string]$x.ProviderName; $msg = [string]$x.Message
        if ($prov -eq $BackupMgrProvider) { $bm += $x; continue }
        if ($msg -match 'idle timeout') { continue }
        $lvl = 4; if ($x.Level) { $lvl = [int]$x.Level }
        $class = ''
        if ($prov -eq 'VSS') { $class = 'VSS' }
        elseif ($prov -eq 'volsnap') { $class = 'volsnap' }
        elseif ($prov -match 'SQLWRITER' -or $msg -match 'SqlServerWriter') { $class = 'SQL Writer' }
        elseif ($prov -match $HypervisorRx) { $class = 'Hypervisor/Veeam' }
        elseif ($prov -match $StorageProviderRx -and $lvl -le 3) { $class = 'Storage' }
        elseif ($prov -eq 'Microsoft-Windows-Resource-Exhaustion-Detector') { $class = 'Resources' }
        elseif ($prov -eq 'Service Control Manager' -and $msg -match $ServiceMsgRx -and -not ($x.Id -eq 7036 -and $msg -match 'Volume Shadow|Shadow Copy')) { $class = 'Service' }
        if (-not $class) { continue }
        $first = Short (($msg -split "`r?`n")[0]) 220
        $hr = (([regex]::Matches($msg, $HrRx) | ForEach-Object Value | Select-Object -Unique) -join ', ')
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
        $jobs += [pscustomobject]@{ Source=$src; Start=(Fmt $start); StartRaw=$start; End=(Fmt $e.TimeCreated); EndRaw=$e.TimeCreated; Minutes=$dur; Status=$status; Errors=$errs }
    }
}
$openJobList = @()
foreach ($k in @($openJobs.Keys)) { $openJobList += [pscustomobject]@{ Source=$k; Started=(Fmt $openJobs[$k]); Note='No finish event logged' } }

# ---- 3b. .bak ProfileList keys (any system) and DC / NTDS evidence (DC only)
$bakRows = @()
foreach ($k in @(Get-ChildItem $ProfileListKey -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like '*.bak' })) {
    $pp = ''; try { $pp = [string](Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop).ProfileImagePath } catch { }
    $bakRows += [pscustomobject]@{ Key=$k.PSChildName; ProfilePath=$pp }
}
$dcAll = @(); $openInst = @(); $flushFail = @(); $vss8193 = @()
$raw = @()
$raw += @(Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='VSS'; StartTime=$cutoff } -ErrorAction SilentlyContinue)
$raw += $bm
if ($isDC) {
    $raw += @(Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName=$EsentProvider; StartTime=$cutoff } -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Message) -match '^lsass' -and ($EsentIds -contains $_.Id) })
    $raw += @(Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName=$ProfileSvcProvider; StartTime=$cutoff } -ErrorAction SilentlyContinue | Where-Object { $_.Level -le 3 })
    $raw += @(Get-WinEvent -FilterHashtable @{ LogName=$DirServiceLog; StartTime=$cutoff } -ErrorAction SilentlyContinue | Where-Object { $_.Level -le 3 })
}
foreach ($x in $raw) {
    $lv = ''; if ($x.LevelDisplayName) { $lv = [string]$x.LevelDisplayName }
    $dcAll += [pscustomobject]@{ TimeRaw=$x.TimeCreated; Source=[string]$x.ProviderName; Id=$x.Id; Level=$lv; Text=(Short $x.Message $TextMaxLen) }
}
$dcAll = @($dcAll | Sort-Object TimeRaw)
$vss8193 = @($dcAll | Where-Object { $_.Source -eq 'VSS' -and $_.Id -eq $VssBakEventId })
if ($isDC) {
    $lsOpen = @($dcAll | Where-Object { $_.Source -eq $EsentProvider -and $_.Id -eq $EsentOpenId })
    $lsStop = @($dcAll | Where-Object { $_.Source -eq $EsentProvider -and $_.Id -eq $EsentStopId })
    foreach ($o in $lsOpen) {
        $oT = $o.TimeRaw
        $stopped  = @($lsStop | Where-Object { $_.TimeRaw -ge $oT })
        $snapNear = @($dcAll | Where-Object { $_.Source -eq $EsentProvider -and $_.Id -eq $EsentSnapPathId -and $_.Text -match $SnapshotPathRx -and (AbsV (($_.TimeRaw - $oT).TotalSeconds)) -le $SnapshotMatchSec })
        if ($stopped.Count -eq 0 -and $snapNear.Count -gt 0) { $openInst += $o }
    }
    $flushFail = @($dcAll | Where-Object { $_.Source -eq $EsentProvider -and ($EsentFlushFailIds -contains $_.Id) -and $_.Text -match $EsentFlushFailRx })
}

# ---- 4. Cove log
$cove = @(); $coveFiles = 0
if (Test-Path -LiteralPath $CoveLogPath) {
    $files = @(Get-ChildItem -LiteralPath $CoveLogPath -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $cutoff } | Sort-Object LastWriteTime | Select-Object -Last $MaxCoveFiles)
    $coveFiles = $files.Count
    foreach ($cf in $files) {
        foreach ($ln in @(Get-Content -LiteralPath $cf.FullName -ErrorAction SilentlyContinue)) {
            if ($ln -match '^\[(?<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\]\s+\[(?<lvl>\w)\]\s+\[(?<tid>\d+)\]\s*(?<msg>.*)$') {
                $ts = $Matches['ts']; $lvl = $Matches['lvl']; $msg = $Matches['msg'].Trim()
                $t = Stamp $ts
                if (-not $t -or $t -lt $cutoff) { continue }
                $isJob = $msg -match '^Backup (started|finished) for data source'
                $isVss = $msg -match $CoveLineRx
                if ($isJob -or ($lvl -ne 'L' -and $isVss)) { $cove += [pscustomobject]@{ Time=$t; Level=$lvl; File=$cf.Name; Msg=$msg } }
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
            $jobs += [pscustomobject]@{ Source=$src; Start=(Fmt $st); StartRaw=$st; End=(Fmt $c.Time); EndRaw=$c.Time; Minutes=$dur; Status=$status; Errors=$errs }
        }
    }
}
$failed = @($jobs | Where-Object { $_.Status -ne 'Completed' })

# ---- 5. SQL Writer log
$wl = @()
if (Test-Path -LiteralPath $SqlWriterLogPath) {
    foreach ($line in Get-Content -LiteralPath $SqlWriterLogPath) {
        if ($line -match '^\[(?<ts>[^,]+),\s*TID\s*(?<tid>\w+)\]\s*(?<msg>.*)$') {
            $t = Stamp $Matches['ts']; $tid = $Matches['tid']; $msg = $Matches['msg'].Trim()
            if ($t -and $t -ge $cutoff) { $wl += [pscustomobject]@{ Time=$t; TID=$tid; Msg=$msg } }
        }
    }
}
$wl = @($wl | Sort-Object Time)
$q = @(); $sets = @()
foreach ($w in $wl) {
    if ($w.Msg -match 'VSS SQL BACKUP BEGIN - ID: (\w+)') { $q += [pscustomobject]@{ Begin=$w.Time } }
    elseif ($w.Msg -match 'VSS SQL BACKUP END - ID: (\w+)') {
        if ($q.Count -gt 0) { $b0 = $q[0]; $q = @($q | Select-Object -Skip 1); $sets += [pscustomobject]@{ Begin=$b0.Begin; End=$w.Time } }
    }
}
foreach ($b0 in $q) { $sets += [pscustomobject]@{ Begin=$b0.Begin; End=$null } }
$setRows = @(); $n = 0
foreach ($b0 in @($sets | Sort-Object Begin)) {
    $n++
    $upper = $now; if ($b0.End) { $upper = $b0.End }
    $inSet = @($wl | Where-Object { $_.Time -ge $b0.Begin -and $_.Time -le $upper })
    $fr   = @($inSet | Where-Object { $_.Msg -match 'OnFreeze' }) | Select-Object -First 1
    $thaw = @($inSet | Where-Object { $_.Msg -match 'OnThaw' }) | Select-Object -First 1
    $bc   = @($inSet | Where-Object { $_.Msg -match 'OnBackupComplete' }) | Select-Object -First 1
    $frSec = $null; if ($fr -and $thaw) { $frSec = R1 (($thaw.Time - $fr.Time).TotalSeconds) }
    $bcMin = $null; if ($bc -and $b0.End) { $bcMin = R1 (($b0.End - $bc.Time).TotalMinutes) }
    $status = 'Complete'; if (-not $b0.End) { $status = 'No END logged' }
    $bcT = $null; if ($bc) { $bcT = $bc.Time }
    $setRows += [pscustomobject]@{ Set=$n; Begin=(Fmt $b0.Begin); FreezeToThawSec=$frSec; BackupComplete=(Fmt $bcT); End=(Fmt $b0.End); BCtoEndMin=$bcMin; Status=$status; BcTime=$bcT }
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
foreach ($c in $cove) { foreach ($h in @([regex]::Matches($c.Msg, $HrRx) | ForEach-Object Value | Select-Object -Unique)) { $errRows += [pscustomobject]@{ Time=$c.Time; Code=$h; Source=('Cove ' + $c.File); Text=$c.Msg } } }
foreach ($x in $ev) { foreach ($h in @($x.HR -split ', ' | Where-Object { $_ })) { $errRows += [pscustomobject]@{ Time=$x.Time; Code=$h; Source=$x.Source; Text=$x.Text } } }
$errView = @()
foreach ($g in @($errRows | Sort-Object Time | Group-Object { $_.Code + '|' + $_.Source })) {
    $first = $g.Group[0]; $last = $g.Group[$g.Count - 1]
    $meaning = 'See log text; no lookup entry.'
    if ($hrMeaning.ContainsKey($first.Code)) { $meaning = $hrMeaning[$first.Code] }
    $errView += [pscustomobject]@{ First=(Fmt $first.Time); Last=(Fmt $last.Time); Code=$first.Code; Meaning=$meaning; Source=$first.Source; Count=$g.Count; Text=(Short $first.Text 200); TimeRaw=$first.Time }
}

# ---- 7. Failure window
$anchored = $false; $ft = $null; $anchorNote = ''
if ($ftParam) { $ft = $ftParam; $anchored = $true; $anchorNote = 'Failure time supplied.' }
elseif ($failed.Count -gt 0) {
    $ft = ($failed | Sort-Object EndRaw -Descending | Select-Object -First 1).EndRaw; $anchored = $true
    $anchorNote = 'Window centered on the latest failed backup job end. Use -FailureTime to override.'
} else {
    $cand = @($ev | Where-Object { ($_.Class -eq 'VSS' -or $_.Class -eq 'volsnap') -and $_.Level -le 3 } | Sort-Object Time -Descending | Select-Object -First 1)
    if ($cand.Count -gt 0) { $ft = $cand[0].Time; $anchored = $true; $anchorNote = 'Window centered on the latest VSS/volsnap error. Use -FailureTime to override.' }
    else { $anchorNote = "No failed job or VSS/volsnap error found in the last $LastHours h. Showing the whole period; use -FailureTime to focus." }
}
if ($anchored) { $wS = $ft.AddMinutes(0 - $WindowMinutes); $wE = $ft.AddMinutes($WindowMinutes) } else { $wS = $cutoff; $wE = $now }
# No -FailureTime given: widen the window to cover the whole failed job (start to end)
if (-not $ftParam -and $failed.Count -gt 0) {
    $fj = $failed | Sort-Object EndRaw -Descending | Select-Object -First 1
    if ($fj.StartRaw) { $wS = $fj.StartRaw.AddMinutes(-5); $wE = $fj.EndRaw.AddMinutes(5) }
}
$win = @($ev | Where-Object { $_.Time -ge $wS -and $_.Time -le $wE } | Sort-Object Time)

$dcView = @()
$inWin = @($dcAll | Where-Object { $_.TimeRaw -ge $wS -and $_.TimeRaw -le $wE })
foreach ($g in @($inWin | Group-Object { if ($_.Source -eq 'ESENT' -or $_.Source -eq 'Backup Manager') { [string]$_.TimeRaw.Ticks + '|' + $_.Id } else { [string]$_.Id + '|' + $_.Source + '|' + ($_.Text -replace '\d+','#') } })) {
    $f1 = $g.Group[0]; $l1 = $g.Group[$g.Count - 1]
    $t = $f1.Text
    if ($g.Count -gt 1) { $t = '[x' + $g.Count + ', last ' + (Fmt $l1.TimeRaw) + '] ' + $t }
    $dcView += [pscustomobject]@{ Time=(Fmt $f1.TimeRaw); Source=$f1.Source; Id=$f1.Id; Level=$f1.Level; Text=$t; Sort=$f1.TimeRaw }
}
$dcView = @($dcView | Sort-Object Sort)

# Veeam guest logs (only if Veeam is installed)
$vl = @()
if ($VeeamInstalled) {
    foreach ($p in $veeamLogs) {
        foreach ($f in @(Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $wS } | Select-Object -First $MaxVeeamFiles)) {
            foreach ($ln in @(Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue)) {
                if ($ln -notmatch $VeeamLineRx) { continue }
                $t = $null
                if ($ln -match '\[(\d{2})\.(\d{2})\.(\d{4}) (\d{2}:\d{2}:\d{2})') { $t = Stamp ($Matches[3] + '-' + $Matches[2] + '-' + $Matches[1] + ' ' + $Matches[4]) }
                elseif ($ln -match '(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})') { $t = Stamp $Matches[1] }
                if ($t -and $t -ge $wS -and $t -le $wE) { $vl += [pscustomobject]@{ Time=$t; File=$f.Name; Text=(Short ($ln -replace '^\[\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}:\d{2}\.\d+\]\s*','') 300) } }
            }
        }
    }
}
$vlRows = @()
foreach ($v in @($vl | Sort-Object Time | Select-Object -First $MaxVeeamRows)) { $vlRows += [pscustomobject]@{ Time=(Fmt $v.Time); File=$v.File; Text=$v.Text } }

# ---- 8. Backup application root cause
$rc = @(); $next = @(); $timeCheck = ''
foreach ($f in $failed) {
    $jE = $f.EndRaw.AddMinutes(1); $jS = $f.EndRaw.AddMinutes(-31)
    $cf = @($cove | Where-Object { $_.Msg -match ('Backup finished for data source ' + [regex]::Escape($f.Source)) }) | Select-Object -Last 1
    if ($cf) {
        $diff = AbsV (($cf.Time - $f.EndRaw).TotalSeconds)
        if ($diff -le 5) { $timeCheck = 'Cove log and event log agree for ' + $f.Source + '.' }
        else { $timeCheck = 'WARNING: Cove log and event log differ by ' + (R1 ($diff/60)) + ' min for ' + $f.Source + '.' }
    }
    foreach ($t in @($timeouts | Where-Object { $_.Time -ge $jS -and $_.Time -le $jE })) {
        $rc += "Cause: $($t.Line) logged $(Fmt $t.Time) in $($t.File). Limit $($t.Ms) ms ($($t.Minutes) min). Timer start: $(Fmt $t.TimerStart)."
        $m2 = @($setRows | Where-Object { $_.BcTime -and (AbsV (($_.BcTime - $t.TimerStart).TotalSeconds)) -le 120 }) | Select-Object -First 1
        if ($m2) { $rc += "Verified: SQL Writer set $($m2.Set) logged OnBackupComplete at $($m2.BackupComplete); END $($m2.End) ($($m2.BCtoEndMin) min later)."; $next += 'Find what delayed SQL Writer BackupComplete: SQL ERRORLOG, blocking sessions, msdb.dbo.backupset.' }
    }
    foreach ($e in @($errView | Where-Object { $_.TimeRaw -ge $jS -and $_.TimeRaw -le $jE -and $_.Source -like 'Cove*' })) { $rc += "Error: $($e.Code) at $($e.First). $($e.Meaning)" }
}
if ($failed.Count -gt 0 -and $rc.Count -eq 0) { $rc += 'No timeout or error code found in the backup application logs for the failed job.' }
if ($failed.Count -gt 0) { $next += 'Review the backup application log around the job finish time for the first error.' }

# ---- 9. Findings
$fd = @()
foreach ($o in $openInst) { $fd += [pscustomobject]@{ Priority='High'; Area='NTDS snapshot'; Finding="lsass started an ESE recovery instance on a snapshot copy of ntds.dit at $(Fmt $o.TimeRaw) and no instance-stopped event followed. The NTDS writer may be holding its lock."; Action='Likely cause of vssadmin/backup hangs on this DC. Capture vsstrace before restarting NTDS or rebooting.' } }
if ($flushFail.Count -gt 0) { $fd += [pscustomobject]@{ Priority='High'; Area='NTDS snapshot'; Finding="$($flushFail.Count) ESENT flush failure event(s) (-1032, write protected) on the snapshot copy. First at $(Fmt $flushFail[0].TimeRaw)."; Action='Snapshot was read-only during NTDS recovery. Check the backup agent and filter drivers (fltmc instances).' } }
foreach ($j in $openJobList) { $fd += [pscustomobject]@{ Priority='High'; Area='Backup job'; Finding="$($j.Source) started $($j.Started) with no finish event logged."; Action='Job may be stalled on VSS.' } }
if ($bakRows.Count -gt 0) { $fd += [pscustomobject]@{ Priority='High'; Area='ProfileList .bak'; Finding="$($bakRows.Count) .bak key(s) in ProfileList. $($vss8193.Count) VSS $VssBakEventId event(s) in the searched period."; Action='Fix the broken profile; .bak keys make the Shadow Copy Optimization Writer fail.' } }
elseif ($vss8193.Count -gt 0) { $fd += [pscustomobject]@{ Priority='Medium'; Area="VSS $VssBakEventId"; Finding="$($vss8193.Count) event(s) but no .bak key now."; Action='Read the event text for the failing routine.' } }
foreach ($f in $failed) { $fd += [pscustomobject]@{ Priority='High'; Area='Backup job'; Finding="$($f.Source) finished $($f.End) with status $($f.Status), errors $($f.Errors)."; Action='See Backup Application Root Cause.' } }
foreach ($w in $writers) { if ($w.State -notmatch 'Stable' -or ($w.LastError -and $w.LastError -notmatch 'No error')) { $fd += [pscustomobject]@{ Priority='High'; Area='VSS writer'; Finding="Writer '$($w.Name)' is $($w.State); last error: $($w.LastError)."; Action='Review the application behind the writer.' } } }
$vssErr = @($win | Where-Object { $_.Class -eq 'VSS' -and $_.Level -le 2 })
if ($vssErr.Count -gt 0) { $fd += [pscustomobject]@{ Priority='High'; Area='VSS events'; Finding="$($vssErr.Count) VSS error event(s) in the window. First: Id $($vssErr[0].Id) at $(Fmt $vssErr[0].Time): $($vssErr[0].Text)"; Action='Event text names the writer, provider, or volume.' } }
$vsn = @($win | Where-Object { $_.Class -eq 'volsnap' })
if ($vsn.Count -gt 0) { $fd += [pscustomobject]@{ Priority='High'; Area='volsnap'; Finding="$($vsn.Count) volsnap event(s). First: Id $($vsn[0].Id) at $(Fmt $vsn[0].Time): $($vsn[0].Text)"; Action='Check disk health and free space.' } }
$sqe = @($win | Where-Object { $_.Class -eq 'SQL Writer' -and $_.Level -le 3 })
if ($sqe.Count -gt 0) { $fd += [pscustomobject]@{ Priority='High'; Area='SQL Writer events'; Finding="$($sqe.Count) event(s). First at $(Fmt $sqe[0].Time): $($sqe[0].Text)"; Action='Check the SQL Server ERRORLOG.' } }
$sto = @($win | Where-Object { $_.Class -eq 'Storage' })
if ($sto.Count -gt 0) { $fd += [pscustomobject]@{ Priority='High'; Area='Storage'; Finding="$($sto.Count) disk/file system event(s). First: $($sto[0].Source) Id $($sto[0].Id) at $(Fmt $sto[0].Time)."; Action='Check disk latency and the datastore.' } }
$svcEv = @($win | Where-Object { $_.Class -eq 'Service' })
if ($svcEv.Count -gt 0) { $fd += [pscustomobject]@{ Priority='Medium'; Area='Services'; Finding="$($svcEv.Count) service event(s). First: $(Fmt $svcEv[0].Time): $($svcEv[0].Text)"; Action='Confirm services were not stopped during the backup.' } }
$res = @($win | Where-Object { $_.Class -eq 'Resources' })
if ($res.Count -gt 0) { $fd += [pscustomobject]@{ Priority='Medium'; Area='Resources'; Finding="Resource exhaustion at $(Fmt $res[0].Time): $($res[0].Text)"; Action='Review memory sizing.' } }
$hvEv = @($win | Where-Object { $_.Class -eq 'Hypervisor/Veeam' -and $_.Level -le 3 })
if ($hvEv.Count -gt 0) { $fd += [pscustomobject]@{ Priority='Medium'; Area='Hypervisor/Veeam'; Finding="$($hvEv.Count) warning/error event(s). First: $(Fmt $hvEv[0].Time): $($hvEv[0].Text)"; Action='Check tools or integration services and Veeam logs.' } }
if ($VeeamInstalled) { $fd += [pscustomobject]@{ Priority='Info'; Area='Veeam'; Finding="Veeam detected (services: $($veeamSvc.Count), registry key: $veeamReg, log folders: $($veeamLogs.Count)). $($vl.Count) freeze/thaw line(s) in the window."; Action='See Veeam Guest Log Lines.' } }
if ($hv -eq 'VMware') { $t3 = $svcRows | Where-Object { $_.Service -eq 'VMTools' }; if (-not $t3 -or $t3.Status -ne 'Running') { $fd += [pscustomobject]@{ Priority='High'; Area='Hypervisor tools'; Finding='VMware Tools is not running.'; Action='Start VMware Tools.' } } }
if ($hv -eq 'Hyper-V') { $t3 = $svcRows | Where-Object { $_.Service -eq 'vmicvss' }; if (-not $t3 -or $t3.Status -ne 'Running') { $fd += [pscustomobject]@{ Priority='High'; Area='Hypervisor tools'; Finding='Hyper-V VSS requestor (vmicvss) is not running.'; Action='Start it and enable the Backup integration service.' } } }
foreach ($p in @($providers | Where-Object { $_.Name -notmatch 'Microsoft' })) { $fd += [pscustomobject]@{ Priority='Medium'; Area='VSS provider'; Finding="Non-Microsoft VSS provider: $($p.Name) ($($p.Type), $($p.Version))."; Action='Check its logs for latency or failures.' } }
foreach ($v in @($vols | Where-Object { $null -ne $_.FreePct -and $_.FreePct -lt $LowDiskPct })) { $fd += [pscustomobject]@{ Priority='Medium'; Area='Disk space'; Finding="Volume $($v.Drive) has $($v.FreePct)% free ($($v.FreeGB) GB)."; Action='Free space on the volume.' } }
if ($writerNote) { $fd += [pscustomobject]@{ Priority='Info'; Area='Writers'; Finding=$writerNote; Action='' } }

$high = @($fd | Where-Object { $_.Priority -eq 'High' }).Count
$vs = ''
if ($openInst.Count -gt 0)   { $verdict = 'NTDS WRITER LIKELY STUCK (ESE snapshot instance never stopped)' }
elseif ($failed.Count -gt 0) { $verdict = 'FAILED BACKUP FOUND' }
elseif ($high -gt 0)         { $verdict = 'GUEST-SIDE EVIDENCE FOUND' }
else { $verdict = 'NO FAULT RECORDED IN GUEST'; $vs = 'background:#fff4e5;color:#b35c00' }
$fdSorted = @($fd | Sort-Object @{ Expression = { switch ($_.Priority) { 'High' {0} 'Medium' {1} default {2} } } })
$summary = ''
if ($bakRows.Count -gt 0 -or $vss8193.Count -gt 0) { $summary += "VSS $VssBakEventId .bak profile errors: $($vss8193.Count). " }
if ($flushFail.Count -gt 0) { $summary += "Snapshot recovery flush failures: $($flushFail.Count). " }
if ($openInst.Count -gt 0)  { $summary += "ESE instance(s) opened on snapshot with no stop event: $($openInst.Count). " }
if ($openJobList.Count -gt 0) { $summary += "Backup job(s) with no finish event: $($openJobList.Count). " }

# ---- 10. Report
$hvInfo = "Hypervisor: $hv | OS: $($os.Caption) $($os.BuildNumber) | Last boot: $(Fmt $os.LastBootUpTime) | Domain controller: $isDC | Veeam: $VeeamInstalled"
$backupHtml = ''
if ($failed.Count -gt 0) {
    $rcHtml = ''; foreach ($r in $rc) { $rcHtml += ('<li>' + (Enc $r) + '</li>') }
    $nextHtml = ''; foreach ($r in @($next | Select-Object -Unique)) { $nextHtml += ('<li>' + (Enc $r) + '</li>') }
    $backupHtml = '<h2>Failed Backup Jobs</h2>' + (Tbl $failed @('Source','Start','End','Minutes','Status','Errors')) +
                  '<h2>Backup Application Root Cause</h2><p class="note">' + (Enc $timeCheck) + '</p><ul>' + $rcHtml + '</ul><h2>Next Steps</h2><ul>' + $nextHtml + '</ul>'
}
# Section helper: collapsible block; omitted when there is nothing to show. $open = expanded by default.
function Sec([string]$title, $items, [string[]]$props, [bool]$open, [string]$cls = '') {
    if (@($items).Count -eq 0) { return '' }
    $o = ''; if ($open) { $o = ' open' }
    return ('<details' + $o + '><summary>' + (Enc $title) + ' (' + @($items).Count + ')</summary>' + (Tbl $items $props $cls) + '</details>')
}
$dcHtml = ''
if ($isDC) { $dcHtml = Sec 'DC snapshot timeline (window)' $dcView @('Time','Source','Id','Level','Text') $true 'tl' }
$sqlHtml = Sec 'SQL Writer snapshot start/end' $setRows @('Set','Begin','FreezeToThawSec','BackupComplete','End','BCtoEndMin','Status') $true
$veeamHtml = ''
if ($VeeamInstalled) { $veeamHtml = Sec 'Veeam guest log lines (window)' $vlRows @('Time','File','Text') $true }
$envHtml = '<details><summary>Environment: writers, providers, services, volumes</summary>' + (Tbl $writers @('Name','State','LastError')) + (Tbl $providers @('Name','Type','Version')) + (Tbl $svcRows @('Service','Status','StartType')) + (Tbl $vols @('Drive','SizeGB','FreeGB','FreePct')) + '</details>'
$refHtml = '<details><summary>Reference</summary>' + (Tbl $ReferenceRows @('Item','Detail','Source')) + '</details>'
$bakHtml = Sec 'Profile .bak keys' $bakRows @('Key','ProfilePath') $true
$openHtml = Sec 'Backup jobs with no finish event' $openJobList @('Source','Started','Note') $true
$errHtml = Sec 'Error codes (searched period)' $errView @('First','Last','Code','Meaning','Source','Count','Text') $true
$fdHigh = @($fdSorted | Where-Object { $_.Priority -ne 'Info' })

$html = @"
<!DOCTYPE html><html><head><meta charset='UTF-8'><title>VSS Analysis</title><style>$ReportCss</style></head><body><div class="wrap">
<h1>VSS / Backup Failure Analysis</h1>
<p class="note">$(Enc $env:COMPUTERNAME) | Generated $(Enc (Fmt $now)) (US Eastern) | Last $LastHours h | Window $(Enc (Fmt $wS)) to $(Enc (Fmt $wE))</p>
<div class="verdict" style="$vs">$(Enc $verdict)</div>
<p class="summary">$(Enc $summary)</p>
<h2>Findings</h2>
$(Tbl $fdHigh @('Priority','Area','Finding','Action'))
$dcHtml
$bakHtml
$openHtml
$backupHtml
$errHtml
$veeamHtml
$sqlHtml
</div></body></html>
"@

if (-not (Test-Path -LiteralPath $ReportDir)) { New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null }
$out = Join-Path $ReportDir ($env:COMPUTERNAME + '_VSS_Analysis_Report.html')
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
$html | Out-File -FilePath $out -Encoding UTF8

Write-Host "VERDICT: $verdict"
if ($summary) { Write-Host $summary }
Write-Host $anchorNote
Write-Host $writerNote
foreach ($f in $failed) { Write-Host "Failed: $($f.Source) ended $($f.End) (status $($f.Status), errors $($f.Errors))" -ForegroundColor Red }
foreach ($x in @($fdSorted | Select-Object -First 5)) { Write-Host "[$($x.Priority)] $($x.Area): $($x.Finding)" }
Write-Host "Report: $out" -ForegroundColor Green
