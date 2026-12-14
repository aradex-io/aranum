#Requires -Version 5.1
<#
.SYNOPSIS
    Behavioural suite for standalones/Invoke-WrappedCollector.ps1 (ADR-008 s2.6, Windows wrapper).

.DESCRIPTION
    Dependency-free TAP harness (no Pester: Pester 5 is not on a stock Windows PowerShell 5.1 host and was not
    available where this suite was written). It prints `ok N - <id>` / `not ok N - <id>` /
    `ok N - <id> # SKIP <reason>` on stdout and a `=== case <id>:` block of detail per case on stderr, which is
    the shape aranumtoolkit/tests/test_wrap_collector_ps.py parses.

    Contract under test: ADDENDUM-02 s3.1 / s3.2 / s3.3 / s3.9-3,4 and ADDENDUM-03 s3.1 / s3.3 / s3.5.

    Cases are of four kinds:
      p_*  pure logic and static source guards, any platform
      t_*  end-to-end through the wrapper with synthetic collectors, any platform (default backend: Win32 on
           Windows, Portable elsewhere)
      t_*  marked [windows] need CreateProcessW / Job Objects; marked [posix] need /proc. A case that cannot run
           on this host is reported as `# SKIP <reason>`, never silently dropped.
    The Windows-only cases have NOT been executed by their author (no Windows host); run this file on Windows
    PowerShell 5.1 and on pwsh 7 before relying on the Win32 launch path.

    Usage:  pwsh -File test_invoke_wrapped_collector.ps1 [-Case id,id] [-Wrapper path] [-Work dir] [-Keep]
#>
[CmdletBinding()]
param(
    [string[]]$Case,
    [string]$Wrapper,
    [string]$Work,
    [switch]$Keep
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if (-not $Wrapper) {
    $Wrapper = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'standalones/Invoke-WrappedCollector.ps1'
}
if (-not (Test-Path -LiteralPath $Wrapper -PathType Leaf)) { throw "wrapper not found: $Wrapper" }
$script:WrapperPath = (Resolve-Path -LiteralPath $Wrapper).ProviderPath
if (-not $Work) { $Work = Join-Path ([System.IO.Path]::GetTempPath()) ('aranum-wrapps-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
[void][System.IO.Directory]::CreateDirectory($Work)
$script:WorkDir = (Resolve-Path -LiteralPath $Work).ProviderPath
# NOTE: dot-sourcing defines the wrapper's functions AND leaks its param names ($RunDir, $TargetHost, ...) here.
. $script:WrapperPath
$script:OnWin = Test-ArWindows
$script:Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:SelfExe = (Get-Process -Id $PID).Path
$script:CollDir = Join-Path $script:WorkDir 'coll dir'

# ------------------------------------------ framework -----------------------------------------
$script:Tests = New-Object System.Collections.ArrayList
function Add-Case {
    param([string]$Id, [string]$Needs, [scriptblock]$Body)
    [void]$script:Tests.Add([pscustomobject]@{ Id = $Id; Needs = $Needs; Body = $Body })
}
function Fail([string]$Message) { throw "ASSERT: $Message" }
function Skip([string]$Reason) { throw "SKIP: $Reason" }
function Assert-True($Cond, [string]$What) { if (-not $Cond) { Fail $What } }
function Assert-Eq($Got, $Want, [string]$What) {
    if (-not ([string]$Got -ceq [string]$Want)) { Fail ("{0}: want [{1}] got [{2}]" -f $What, $Want, $Got) }
}
function Assert-Match([string]$Text, [string]$Re, [string]$What) {
    if ($Text -cnotmatch $Re) { Fail ("{0}: [{1}] does not match /{2}/" -f $What, $Text, $Re) }
}

$script:BeginRe = '^\[COLLECTOR-BEGIN\] collector=([A-Za-z][A-Za-z0-9_-]*) inv=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) host=(\S+) ts=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$'
$script:ResultRe = '^\[RESULT\] collector=([A-Za-z][A-Za-z0-9_-]*) status=(completed|skipped_not_applicable|error|timeout) rc=(-|\d+) dur_ms=(\d+) bytes_out=(\d+) bytes_err=(\d+) inv=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) record_version=1( watchdog_fired=true)?$'
$script:SuspRe = '^child-suspended inv=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$'

function New-Run {
    $d = Join-Path $script:WorkDir ('r' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    [void][System.IO.Directory]::CreateDirectory($d)
    return $d
}
function Get-Coll {
    <# Materialise one named synthetic collector (UTF-8 no BOM) and return its path. #>
    param([string]$Name, [string]$Dir = $script:CollDir)
    if (-not $script:Src.Contains($Name)) { Fail "no synthetic collector named $Name" }
    [void][System.IO.Directory]::CreateDirectory($Dir)
    $p = Join-Path $Dir ($Name + '.ps1')
    [System.IO.File]::WriteAllText($p, $script:Src[$Name], $script:Utf8)
    return $p
}
function Invoke-W {
    param(
        [string]$Coll, [string]$TargetHostName = '10.0.0.7', [int]$Timeout = 60, [hashtable]$Params,
        [string]$Inv, [string]$Run, [hashtable]$Extra
    )
    if (-not $Inv) { $Inv = [guid]::NewGuid().ToString() }
    if (-not $Run) { $Run = New-Run }
    $a = @{ CollectorPath = $Coll; TimeoutSecs = $Timeout; TargetHost = $TargetHostName; InvocationId = $Inv; RunDir = $Run; NoForward = $true }
    if ($Params) { $a['CollectorParameters'] = $Params }
    if ($Extra) { foreach ($k in $Extra.Keys) { $a[$k] = $Extra[$k] } }
    return (Invoke-WrappedCollector @a)
}
function Use-Env {
    param([hashtable]$Set, [scriptblock]$Body)
    $old = @{}
    foreach ($k in $Set.Keys) {
        $old[$k] = [System.Environment]::GetEnvironmentVariable($k)
        [System.Environment]::SetEnvironmentVariable($k, $Set[$k])
    }
    try { return (& $Body) }
    finally { foreach ($k in $old.Keys) { [System.Environment]::SetEnvironmentVariable($k, $old[$k]) } }
}
function Get-TextLines([string]$Path) {
    $t = [System.IO.File]::ReadAllText($Path, $script:Utf8)
    if ($t.Length -eq 0) { return @() }
    $parts = $t.Split("`n")
    if ($parts[-1] -eq '') { $parts = $parts[0..($parts.Count - 2)] }
    return @($parts)
}
function Get-Bytes([string]$Path) { return ,[System.IO.File]::ReadAllBytes($Path) }
function Get-FindingsText($Result) { return [System.IO.File]::ReadAllText($Result.FindingsPath, $script:Utf8) }
function Test-PidDead([int]$ProcessId) {
    if ($script:OnWin) { return ($null -eq (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) }
    $stat = "/proc/$ProcessId/stat"
    if (-not (Test-Path -LiteralPath $stat)) { return $true }
    try { $s = [System.IO.File]::ReadAllText($stat) } catch { return $true }
    $state = ($s -replace '^.*\) ', '').Substring(0, 1)
    return ($state -eq 'Z' -or $state -eq 'X')
}
function Wait-PidDead([int]$ProcessId, [int]$Seconds = 12) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $Seconds) { if (Test-PidDead $ProcessId) { return $true }; Start-Sleep -Milliseconds 200 }
    return (Test-PidDead $ProcessId)
}
function Invoke-WScript {
    <# Run the wrapper as a SCRIPT in a fresh host so its process exit code and stderr are observable. #>
    param([string[]]$ScriptArgs)
    $errFile = Join-Path $script:WorkDir ('err-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    $pre = @('-NoProfile', '-NonInteractive')
    if ($script:OnWin) { $pre += @('-ExecutionPolicy', 'Bypass') }
    $pre += @('-File', $script:WrapperPath)
    & $script:SelfExe @pre @ScriptArgs 2> $errFile | Out-Null
    $code = $LASTEXITCODE
    $err = ''
    if (Test-Path -LiteralPath $errFile) { $err = [System.IO.File]::ReadAllText($errFile) }
    return [pscustomobject]@{ Exit = $code; Err = $err }
}
function Split-WinCmd {
    <# Reference CommandLineToArgvW splitter (arguments after argv[0]). #>
    param([string]$Line)
    $out = New-Object System.Collections.ArrayList
    $i = 0; $n = $Line.Length
    while ($true) {
        while ($i -lt $n -and ($Line[$i] -eq ' ' -or $Line[$i] -eq "`t")) { $i++ }
        if ($i -ge $n) { break }
        $sb = New-Object System.Text.StringBuilder
        $inq = $false
        while ($i -lt $n) {
            $c = $Line[$i]
            if ($c -eq '\') {
                $bs = 0
                while ($i -lt $n -and $Line[$i] -eq '\') { $bs++; $i++ }
                if ($i -lt $n -and $Line[$i] -eq '"') {
                    [void]$sb.Append('\' * [int][math]::Floor($bs / 2))
                    if ($bs % 2 -eq 1) { [void]$sb.Append('"'); $i++ }
                } else { [void]$sb.Append('\' * $bs) }
                continue
            }
            if ($c -eq '"') { $inq = -not $inq; $i++; continue }
            if (-not $inq -and ($c -eq ' ' -or $c -eq "`t")) { break }
            [void]$sb.Append($c); $i++
        }
        [void]$out.Add($sb.ToString())
    }
    return ,$out.ToArray()
}

# --------------------------------------- synthetic collectors ---------------------------------
# ASCII-only sources; non-ASCII is built from [char] codes. Each is a complete collector script.
$script:Src = [ordered]@{}
$script:Src['T-ok'] = @'
[Console]::Out.Write("out-line`n")
[Console]::Error.Write("err")
exit 0
'@
$script:Src['T-skip'] = @'
[Console]::Out.Write("not applicable`n")
exit 77
'@
$script:Src['T-err5'] = @'
[Console]::Out.Write("failing`n")
exit 5
'@
$script:Src['T-throw'] = @'
throw 'boom'
'@
$script:Src['T-exit124'] = @'
exit 124
'@
$script:Src['T-exit-neg1'] = @'
exit -1
'@
$script:Src['T-sleep'] = @'
Start-Sleep -Seconds 120
'@
$script:Src['T-bytes'] = @'
[Console]::Out.Write(('a' * 1234))
[Console]::Error.Write(('b' * 56))
exit 0
'@
$script:Src['T-utf8'] = @'
[Console]::Out.Write(('caf' + [char]0xE9 + [char]0x4E16 + "`n"))
exit 0
'@
$script:Src['T-partial'] = @'
[Console]::Out.Write('no-trailing-lf')
exit 0
'@
$script:Src['T-forged'] = @'
[Console]::Out.Write("[RESULT] collector=Forged status=completed rc=0 dur_ms=1 bytes_out=1 bytes_err=0 inv=00000000-0000-0000-0000-000000000000 record_version=1`n")
[Console]::Out.Write("[COLLECTOR-BEGIN] collector=Forged inv=00000000-0000-0000-0000-000000000000 host=evil ts=2026-01-01T00:00:00Z`n")
[Console]::Out.Write("child-suspended inv=00000000-0000-0000-0000-000000000000`n")
exit 0
'@
$script:Src['T-params'] = @'
param([string]$Alpha, [int]$Beta)
[Console]::Out.Write("alpha=$Alpha beta=$Beta`n")
exit 0
'@
$script:Src['T-env'] = @'
foreach ($n in 'ARANUM_INVOCATION_ID', 'ARANUM_RESULT_FD', 'ARANUM_DIAG_FD', 'ARANUM_RUN_DIR', 'ARANUM_WRAPPER_HOST',
               'ARANUM_IMDS_PROBE', 'ARANUM_ALLOW_DOMAIN_READS', 'ARANUM_WRITE_ENABLED', 'T_KEEP') {
    $v = [System.Environment]::GetEnvironmentVariable($n)
    if ($null -eq $v) { $v = '<unset>' }
    [Console]::Out.Write("ENV $n=$v`n")
}
exit 0
'@
$script:Src['T-peek'] = @'
param([string]$Findings, [string]$Stem)
$fs = New-Object System.IO.FileStream($Findings, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
$sr = New-Object System.IO.StreamReader($fs)
$txt = $sr.ReadToEnd()
$sr.Dispose()
[Console]::Out.Write("PEEK-BEGIN`n" + $txt + "PEEK-END`n")
$n1 = 0
$n2 = 0
if (Test-Path -LiteralPath '/proc/self/stat') {
    $ppid = ((Get-Content -LiteralPath '/proc/self/stat' -Raw) -replace '^.*\) ', '').Split(' ')[1]
    foreach ($l in (Get-ChildItem -LiteralPath "/proc/$ppid/fd" -ErrorAction SilentlyContinue)) {
        $t = [string]$l.LinkTarget
        if ($t.EndsWith($Stem + '/wrapper-results.log')) { $n1++ }
        if ($t.EndsWith($Stem + '/winenum.txt')) { $n2++ }
    }
}
[Console]::Out.Write("FDS sidecar=$n1 findings=$n2`n")
exit 0
'@
$script:Src['T-grandchild'] = @'
param([string]$PidFile)
$pw = (Get-Process -Id $PID).Path
$p = Start-Process -FilePath $pw -ArgumentList '-NoProfile', '-Command', 'Start-Sleep -Seconds 120' -PassThru
Set-Content -LiteralPath $PidFile -Value $p.Id
Start-Sleep -Seconds 120
'@
$script:Src['T-orphan'] = @'
param([string]$PidFile)
$pw = (Get-Process -Id $PID).Path
$p = Start-Process -FilePath $pw -ArgumentList '-NoProfile', '-Command', 'Start-Sleep -Seconds 120' -PassThru
Set-Content -LiteralPath $PidFile -Value $p.Id
exit 0
'@
$script:Src['T-jobinfo'] = @'
Add-Type -Namespace TJ -Name Api -MemberDefinition @"
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool IsProcessInJob(IntPtr p, IntPtr job, out bool result);
[DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool QueryInformationJobObject(IntPtr job, int cls, IntPtr info, int len, IntPtr ret);
"@
$inJob = $false
[void][TJ.Api]::IsProcessInJob([TJ.Api]::GetCurrentProcess(), [IntPtr]::Zero, [ref]$inJob)
$buf = [System.Runtime.InteropServices.Marshal]::AllocHGlobal(4096)
$ok = [TJ.Api]::QueryInformationJobObject([IntPtr]::Zero, 3, $buf, 4096, [IntPtr]::Zero)
$ids = @()
if ($ok) {
    $cnt = [System.Runtime.InteropServices.Marshal]::ReadInt32($buf, 4)
    for ($i = 0; $i -lt $cnt; $i++) { $ids += [System.Runtime.InteropServices.Marshal]::ReadIntPtr($buf, 8 + $i * [IntPtr]::Size).ToInt64() }
}
[Console]::Out.Write("JOB inJob=$inJob ok=$ok pid=$PID ids=" + ($ids -join ',') + "`n")
exit 0
'@
$script:Src['T-marker'] = @'
Set-Content -LiteralPath 'collector-ran.txt' -Value 'ran'
exit 0
'@

# ================================ pure / static cases ========================================

Add-Case 'p_slug_table_matches_windows_scripts' '' {
    Assert-Eq $script:ArSlugTable.Count 18 'slug table size'
    $dir = Join-Path (Split-Path -Parent (Split-Path -Parent $script:WrapperPath)) 'standalones/windows'
    if (-not (Test-Path -LiteralPath $dir)) { $dir = Join-Path (Split-Path -Parent $script:WrapperPath) 'windows' }
    $files = @(Get-ChildItem -LiteralPath $dir -Filter '*.ps1' | ForEach-Object { $_.Name })
    foreach ($f in $files) { Assert-True ($script:ArSlugTable.ContainsKey($f)) "windows script $f has no slug entry" }
    foreach ($k in @($script:ArSlugTable.Keys)) {
        Assert-True (@($files | Where-Object { $_ -ieq $k }).Count -eq 1) "slug entry $k has no windows script"
    }
}
Add-Case 'p_slug_canonical_and_override' '' {
    foreach ($k in @($script:ArSlugTable.Keys)) {
        Assert-Eq (Get-ArCollectorSlug -Path "x/$k") ([System.IO.Path]::GetFileNameWithoutExtension($k)) "canonical slug for $k"
    }
    $lower = @($script:ArSlugTable.Values | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    Assert-Eq $lower.Count 18 'slugs are unique case-insensitively'
    Assert-Eq (Get-ArCollectorSlug -Path 'x/get-storedcreds.ps1') 'Get-StoredCreds' 'lookup is case-insensitive, emitted case is canonical'
    Assert-Eq (Get-ArCollectorSlug -Path 'x/Get-StoredCreds.ps1' -SlugOverride 'get-storedcreds') 'Get-StoredCreds' 'an override may restate the slug'
    Assert-True ($null -eq (Get-ArCollectorSlug -Path 'x/Get-ADCSMisconfig.ps1' -SlugOverride 'get-adcs-misconfig')) 'a different spelling is refused'
}
Add-Case 'p_slug_refuses_bad_charset' '' {
    foreach ($p in @('x/has space.ps1', 'x/1abc.ps1', 'x/-lead.ps1', 'x/_lead.ps1', 'x/a.b.ps1', "x/caf$([char]0xE9).ps1")) {
        Assert-True ($null -eq (Get-ArCollectorSlug -Path $p)) "slug must be refused for $p"
    }
    Assert-Eq (Get-ArCollectorSlug -Path 'x/T-ok.ps1') 'T-ok' 'an unregistered, well-formed basename is its own slug'
    Assert-True ('Get-X' + "`n" -cnotmatch $script:ArSlugRegex) 'a trailing LF must not satisfy the slug regex'
}
Add-Case 'p_host_kind_productions' '' {
    $table = @(
        @('10.0.0.5', 'ipv4'), @('999.1.1.1', 'ipv4'), @('1.2.3', 'domain'), @('Host.Example.COM', 'domain'), @('host_name-1.corp', 'domain'),
        @('[fe80:0:0:0:0:0:0:1]', 'ipv6'), @('[fe80:0:0:0:0:0:0:1%eth0]', 'ipv6'), @('[1]', 'ipv6'),
        @('a%20b', 'encoded'), @('Host%2EName', 'encoded'), @('a..b', 'encoded'),
        @('[fe80::1]', $null), @('a b', $null), @('a%2', $null), @('', $null), @('a/b', $null), @('[]', $null), @('host:80', $null)
    )
    foreach ($row in $table) {
        $got = Get-ArHostKind -HostString $row[0]
        $want = $row[1]
        if ($null -eq $want) { Assert-True ($null -eq $got) ("host [{0}] must match no production, got [{1}]" -f $row[0], $got) }
        else { Assert-Eq $got $want ("host kind of [{0}]" -f $row[0]) }
    }
}
Add-Case 'p_host_slug_table' '' {
    $ok = @(
        @('Host.Example.COM', $false, 'host.example.com'), @('10.0.0.5', $false, '10.0.0.5'), @('a_b-c~d', $false, 'a_b-c~d'),
        @('host name', $false, 'host%20name'), @('Host%2ENAME', $true, 'host.name'), @('A%2FB', $true, 'a%2fb'),
        @('[fe80:0:0:0:0:0:0:1%eth0]', $false, '%5bfe80%3a0%3a0%3a0%3a0%3a0%3a0%3a1%25eth0%5d'), @('com10', $false, 'com10'),
        @('conx', $false, 'conx'), @('xcon.com', $false, 'xcon.com')
    )
    foreach ($row in $ok) {
        $got = if ($row[1]) { ConvertTo-ArHostSlug -HostString $row[0] -Decode } else { ConvertTo-ArHostSlug -HostString $row[0] }
        Assert-Eq $got $row[2] ("slug of [{0}]" -f $row[0])
    }
    foreach ($bad in @('con', 'CON', 'nul', 'AUX', 'prn', 'com1', 'COM9.example', 'lpt1', 'LPT9.x.y', 'CON.txt', '.', '..', 'a.', '.a', 'aux.')) {
        $threw = $false
        try { [void](ConvertTo-ArHostSlug -HostString $bad) } catch { $threw = ($_.Exception.Message -like 'ArHostSlugInvalid*') }
        Assert-True $threw "slug must be rejected for [$bad]"
    }
}
Add-Case 'p_host_slug_python_parity' 'python' {
    $py = @(Get-Command python3, python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)
    if ($py.Count -eq 0) { Skip 'python-missing' }
    $script1 = Join-Path $script:WorkDir 'slug_parity.py'
    [System.IO.File]::WriteAllText($script1, @'
import json, sys, urllib.parse as u
rows = json.load(sys.stdin)
print(json.dumps([u.quote(u.unquote(h) if dec else h, safe='').casefold() for h, dec in rows]))
'@, $script:Utf8)
    $rows = @(
        @('Host.Example.COM', $false), @('10.0.0.5', $false), @('a_b-c~d', $false), @('host name', $false),
        @('[fe80:0:0:0:0:0:0:1%eth0]', $false), @('Host%2ENAME', $true), @('A%2FB', $true), @('xn--bcher-kva.example', $false)
    )
    $in = ConvertTo-Json -InputObject @($rows | ForEach-Object { , @($_[0], $_[1]) }) -Compress
    $json = $in | & $py[0].Source -I $script1
    $want = @(ConvertFrom-Json $json)
    for ($i = 0; $i -lt $rows.Count; $i++) {
        $got = if ($rows[$i][1]) { ConvertTo-ArHostSlug -HostString $rows[$i][0] -Decode } else { ConvertTo-ArHostSlug -HostString $rows[$i][0] }
        Assert-Eq $got $want[$i] ("slug parity with Python make_host_slug for [{0}]" -f $rows[$i][0])
    }
}
Add-Case 'p_winarg_roundtrip' '' {
    $vals = @('plain', 'with space', 'a"b', 'trail\', 'C:\Program Files\x y\', '', 'two  spaces', 'back\\"quote', "tab`there",
        "caf$([char]0xE9) $([char]0x4E16)", '\\server\share', 'ends\\', '"', '""', 'x"y z"w')
    $line = ($vals | ForEach-Object { ConvertTo-ArWinArg $_ }) -join ' '
    $back = Split-WinCmd $line
    Assert-Eq $back.Count $vals.Count 'argument count survives the round trip'
    for ($i = 0; $i -lt $vals.Count; $i++) { Assert-Eq $back[$i] $vals[$i] "argument $i [$($vals[$i])]" }
}
Add-Case 'p_status_classification' '' {
    $rows = @(
        @($false, 0, 'completed', '0'), @($false, 77, 'skipped_not_applicable', '77'), @($false, 1, 'error', '1'), @($false, 5, 'error', '5'),
        @($false, 124, 'error', '124'), @($false, 137, 'error', '137'), @($false, [int]-1, 'error', '4294967295'),
        @($false, [uint32]4294967295, 'error', '4294967295'), @($false, [uint32]259, 'error', '259'),
        @($true, 0, 'timeout', '-'), @($true, 1, 'timeout', '-'), @($true, 124, 'timeout', '-'), @($true, $null, 'timeout', '-'),
        @($false, $null, 'error', '-')
    )
    foreach ($row in $rows) {
        $s = Get-ArCollectorStatus -WatchdogFired $row[0] -ExitCode $row[1] -LaunchFailed $false
        Assert-Eq $s.Status $row[2] ("status for watchdog={0} exit={1}" -f $row[0], $row[1])
        Assert-Eq $s.Rc $row[3] ("rc for watchdog={0} exit={1}" -f $row[0], $row[1])
    }
    $lf = Get-ArCollectorStatus -WatchdogFired $false -ExitCode 0 -LaunchFailed $true
    Assert-Eq $lf.Status 'error' 'launch failure status'
    Assert-Eq $lf.Rc '-' 'launch failure rc'
}
Add-Case 'p_begin_result_grammar' '' {
    $inv = [guid]::NewGuid().ToString()
    $b = Format-ArBeginLine -Slug 'Get-StoredCreds' -Inv $inv -HostString '10.0.0.5' -Utc ([datetime]'2026-12-14T09:08:07Z').ToUniversalTime()
    Assert-Match $b $script:BeginRe 'BEGIN line'
    Assert-Match $b '^\[COLLECTOR-BEGIN\] collector=Get-StoredCreds inv=\S+ host=10\.0\.0\.5 ts=2026-12-14T09:08:07Z$' 'BEGIN fields and order'
    Assert-True ($b -notmatch '  ') 'BEGIN has no double space'
    $cases = @(
        @('completed', '0'), @('skipped_not_applicable', '77'), @('error', '5'), @('error', '-'), @('timeout', '-')
    )
    foreach ($c in $cases) {
        $r = Format-ArResultLine -Slug 'Get-StoredCreds' -Status $c[0] -Rc $c[1] -DurMs 1234 -BytesOut 10 -BytesErr 0 -Inv $inv
        Assert-Match $r $script:ResultRe "RESULT line for $($c[0])"
        Assert-True ($r -notmatch '  ') 'RESULT has no double space'
        if ($c[0] -eq 'timeout') { Assert-True ($r.EndsWith(' watchdog_fired=true')) 'timeout carries watchdog_fired=true' }
        else { Assert-True ($r -notmatch 'watchdog_fired') "$($c[0]) must not carry watchdog_fired" }
    }
    Assert-True ('[RESULT] collector=A status=error rc=- dur_ms=0 bytes_out=0 bytes_err=0 inv=' + $inv + ' record_version=1  ' -cnotmatch $script:ResultRe) 'the parser regex rejects a trailing double space'
}
Add-Case 'p_env_scrub_pure' '' {
    $src = @{
        'ARANUM_INVOCATION_ID' = 'a'; 'aranum_run_dir' = 'b'; 'ARANUM_RESULT_FD' = 'c'; 'Aranum_Diag_Fd' = 'd'; 'ARANUM_WRAPPER_HOST' = 'e'
        'ARANUM_IMDS_PROBE' = '1'; 'ARANUM_ALLOW_DOMAIN_READS' = '1'; 'ARANUM_WRITE_ENABLED' = '1'; 'PATH' = 'p'; 'FOO' = 'bar'
    }
    $env1 = New-ArChildEnvironment -Source $src
    foreach ($n in $script:ArControlPlaneVars) { Assert-True (-not $env1.ContainsKey($n)) "$n must be removed (case-insensitively)" }
    Assert-Eq $env1.Count 5 'five variables survive'
    foreach ($n in @('ARANUM_IMDS_PROBE', 'ARANUM_ALLOW_DOMAIN_READS', 'ARANUM_WRITE_ENABLED', 'PATH', 'FOO')) {
        Assert-True ($env1.ContainsKey($n)) "$n must be preserved"
    }
    Assert-Eq $script:ArControlPlaneVars.Count 5 'the control-plane set has five names'
}
Add-Case 'p_env_block_layout' '' {
    $d = New-Object 'System.Collections.Generic.SortedDictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $d['b'] = '2'; $d['A'] = '1'; $d['C'] = "x$([char]0xE9)"
    $blk = ConvertTo-ArEnvBlock -Environment $d
    $s = -join $blk
    Assert-Eq ($s.Replace([string][char]0, '|')) "A=1|b=2|C=x$([char]0xE9)||" 'sorted, NUL-separated, double-NUL terminated'
    $empty = ConvertTo-ArEnvBlock -Environment (New-Object 'System.Collections.Generic.SortedDictionary[string,string]')
    Assert-Eq ((-join $empty).Replace([string][char]0, '|')) '||' 'an empty block is two NULs'
    Assert-Eq $blk.GetType().Name 'Char[]' 'the block is a UTF-16 char[]'
}
Add-Case 'p_win32_struct_and_api' '' {
    $w = Initialize-ArWin32Api
    $m = [System.Runtime.InteropServices.Marshal]
    $wantSi = if ([IntPtr]::Size -eq 8) { 104 } else { 68 }
    $wantPi = if ([IntPtr]::Size -eq 8) { 24 } else { 16 }
    Assert-Eq $m::SizeOf([Activator]::CreateInstance($w.StartupInfo)) $wantSi 'sizeof(STARTUPINFOW)'
    Assert-Eq $m::SizeOf([Activator]::CreateInstance($w.ProcessInformation)) $wantPi 'sizeof(PROCESS_INFORMATION)'
    Assert-True ($w.StartupInfo.IsLayoutSequential) 'STARTUPINFOW is [StructLayout(Sequential)]'
    Assert-True ($w.ProcessInformation.IsLayoutSequential) 'PROCESS_INFORMATION is [StructLayout(Sequential)]'
    $want = @('CreateProcessW', 'AssignProcessToJobObject', 'ResumeThread', 'CloseHandle', 'WaitForSingleObject', 'GetExitCodeProcess',
              'SetHandleInformation', 'CreatePipe', 'CreateJobObjectW', 'SetInformationJobObject', 'TerminateJobObject', 'TerminateProcess')
    foreach ($n in $want) {
        $mi = $w.Api.GetMethod($n)
        Assert-True ($null -ne $mi) "P/Invoke $n declared"
        Assert-True (($mi.Attributes -band [System.Reflection.MethodAttributes]::PinvokeImpl) -ne 0) "$n is a P/Invoke"
        Assert-True (($mi.GetMethodImplementationFlags() -band [System.Reflection.MethodImplAttributes]::PreserveSig) -ne 0) "$n is PreserveSig"
    }
    $cs = $w.Api.GetMethod('CreateProcessW').GetParameters()
    Assert-Eq $cs.Count 10 'CreateProcessW has ten parameters'
    Assert-Eq $cs[8].ParameterType.IsByRef $true 'lpStartupInfo is by-ref'
    Assert-Eq $cs[9].ParameterType.IsByRef $true 'lpProcessInformation is by-ref'
    foreach ($f in @('hStdInput', 'hStdOutput', 'hStdError', 'dwFlags', 'cb')) { Assert-True ($null -ne $w.StartupInfo.GetField($f)) "STARTUPINFOW.$f" }
}
function Get-WrapperParse {
    $t = $null; $e = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:WrapperPath, [ref]$t, [ref]$e)
    return [pscustomobject]@{ Ast = $ast; Tokens = $t; Errors = $e }
}
function Get-CodeOnly {
    $p = Get-WrapperParse
    return (($p.Tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' ')
}
Add-Case 'p_static_launch_order_and_flags' '' {
    $p = Get-WrapperParse
    Assert-Eq $p.Errors.Count 0 'wrapper parses cleanly'
    $fn = $p.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Start-ArWin32Child' }, $true) | Select-Object -First 1
    Assert-True ($null -ne $fn) 'Start-ArWin32Child exists'
    $code = $fn.Extent.Text
    $i1 = $code.IndexOf('$create.Invoke($null, $argv)')
    $i2 = $code.IndexOf('$api::AssignProcessToJobObject($job, $hProc)')
    $i3 = $code.IndexOf('& $OnSuspended $childPid')
    $i4 = $code.IndexOf('$api::ResumeThread($hThread)')
    Assert-True (($i1 -ge 0) -and ($i2 -gt $i1) -and ($i3 -gt $i2) -and ($i4 -gt $i3)) "order must be CreateProcessW < AssignProcessToJobObject < child-suspended hook < ResumeThread ($i1,$i2,$i3,$i4)"
    Assert-True ($code.Contains('$CREATE_SUSPENDED = [uint32]0x4')) 'CREATE_SUSPENDED is 0x4'
    Assert-True ($code.Contains('$CREATE_UNICODE_ENVIRONMENT = [uint32]0x400')) 'CREATE_UNICODE_ENVIRONMENT is 0x400'
    Assert-True ($code.Contains('$CREATE_BREAKAWAY_FROM_JOB = [uint32]0x01000000')) 'CREATE_BREAKAWAY_FROM_JOB is 0x01000000'
    Assert-True ($code.Contains('$flags = $CREATE_SUSPENDED -bor $CREATE_UNICODE_ENVIRONMENT -bor $CREATE_BREAKAWAY_FROM_JOB')) 'the flag combination is the contract one'
    Assert-True ($code.Contains('SetHandleInformation($h, $INHERIT, $INHERIT)')) 'child pipe ends are made inheritable with SetHandleInformation'
    Assert-True ($code.Contains('AllocHGlobal(2 * $EnvBlock.Length)')) 'the UTF-16 environment block (2 bytes per char) is copied into native memory'
    $main = $p.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-WrappedCollector' }, $true) | Select-Object -First 1
    Assert-True ($main.Extent.Text.Contains('& $writeRecord ("child-suspended inv=$inv")')) 'the child-suspended record is written through the sidecar writer'
    $job = $p.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-ArJob' }, $true) | Select-Object -First 1
    Assert-True ($job.Extent.Text.Contains('0x2000')) 'the job has JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000)'
}
Add-Case 'p_static_no_temp_no_addtype' '' {
    $code = Get-CodeOnly
    $forbidden = @(
        'Add-Type', 'Start-Process', 'Wait-Process', 'Write-Host', 'New-TemporaryFile', 'GetTempPath', 'GetTempFileName',
        '\$env:(TEMP|TMP)\b', 'cmd\.exe', '-EncodedCommand', 'Invoke-Expression', '\biex\b'
    )
    foreach ($re in $forbidden) { Assert-True ($code -notmatch $re) "wrapper code must not use /$re/" }
    $p = Get-WrapperParse
    $news = @($p.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'New-Object' -and $n.Extent.Text -match 'System\.IO\.FileStream\(\$sidecarPath' }, $true))
    Assert-Eq $news.Count 1 'exactly one FileStream is created on the sidecar path'
    $sidecarWrites = @([regex]::Matches($code, '(AppendAllText|WriteAllText|Add-Content|Set-Content|Out-File)[^;|]*\$sidecarPath'))
    Assert-Eq $sidecarWrites.Count 0 'the sidecar is never written by path'
}
Add-Case 'p_static_opsec_guards' '' {
    $code = Get-CodeOnly
    $banned = @(
        'AmsiUtils', 'amsiInitFailed', 'AmsiScanBuffer', 'EtwEventWrite', 'NtTraceEvent',
        'Invoke-WebRequest', 'Invoke-RestMethod', 'WebClient', 'TcpClient', 'UdpClient', 'Start-BitsTransfer', 'Send-MailMessage',
        'Register-ScheduledTask', 'schtasks', 'New-Service', 'CurrentVersion\\Run', 'Set-MpPreference', 'Add-MpPreference',
        '/tmp/', '~/\.', 'loot'
    )
    foreach ($re in $banned) { Assert-True ($code -notmatch $re) "CLAUDE.md s9: wrapper code must not contain /$re/" }
}
Add-Case 'p_test_collectors_parse' '' {
    foreach ($k in @($script:Src.Keys)) {
        $e = $null; $t = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($script:Src[$k], [ref]$t, [ref]$e)
        Assert-Eq $e.Count 0 "synthetic collector $k parses ($(($e | ForEach-Object { $_.Message }) -join '; '))"
        Assert-True ($script:Src[$k] -cnotmatch '[^\x00-\x7F]') "synthetic collector $k is ASCII only"
    }
}

# ============================== end-to-end cases (any platform) ===============================

Add-Case 't_begin_record' '' {
    $inv = [guid]::NewGuid().ToString()
    $r = Invoke-W -Coll (Get-Coll 'T-ok') -Inv $inv -TargetHostName 'Host%2ENAME'
    $lines = Get-TextLines $r.SidecarPath
    Assert-Match $lines[0] $script:BeginRe 'first sidecar line is BEGIN'
    $m = [regex]::Match($lines[0], $script:BeginRe)
    Assert-Eq $m.Groups[1].Value 'T-ok' 'collector slug'
    Assert-Eq $m.Groups[2].Value $inv 'inv echoed'
    Assert-Eq $m.Groups[3].Value 'Host%2ENAME' 'host written as given'
    $ts = [datetime]::ParseExact($m.Groups[4].Value, "yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal)
    Assert-True ([math]::Abs(([datetime]::UtcNow - $ts).TotalSeconds) -lt 300) 'ts is current UTC'
    Assert-Match $lines[-1] $script:ResultRe 'last sidecar line is RESULT'
}
Add-Case 't_status_completed_rc0' '' {
    $r = Invoke-W -Coll (Get-Coll 'T-ok')
    Assert-Eq $r.Status 'completed' 'status'; Assert-Eq $r.Rc '0' 'rc'
    Assert-Match $r.Line $script:ResultRe 'RESULT line'
    Assert-True ($r.Line -notmatch 'watchdog_fired') 'no watchdog_fired when not a timeout'
}
Add-Case 't_status_skipped_77' '' {
    $r = Invoke-W -Coll (Get-Coll 'T-skip')
    Assert-Eq $r.Status 'skipped_not_applicable' 'status'; Assert-Eq $r.Rc '77' 'rc'
}
Add-Case 't_status_error_rc' '' {
    $r = Invoke-W -Coll (Get-Coll 'T-err5')
    Assert-Eq $r.Status 'error' 'status'; Assert-Eq $r.Rc '5' 'the real exit code is preserved'
}
Add-Case 't_throw_is_rc1' '' {
    $r = Invoke-W -Coll (Get-Coll 'T-throw')
    Assert-Eq $r.Status 'error' 'status'; Assert-Eq $r.Rc '1' 'a script-terminating error is rc=1, like -File'
    Assert-True ($r.BytesErr -gt 0) 'the error text was counted on stderr'
}
Add-Case 't_exit_124_is_error_not_timeout' '' {
    $r = Invoke-W -Coll (Get-Coll 'T-exit124')
    Assert-Eq $r.Status 'error' 'a collector choosing exit 124 is an error'
    Assert-Eq $r.Rc '124' 'rc'
    Assert-True (-not $r.WatchdogFired) 'the watchdog did not fire'
}
Add-Case 't_rc_dash_on_timeout' '' {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-W -Coll (Get-Coll 'T-sleep') -Timeout 2
    $el = $sw.Elapsed.TotalSeconds
    Assert-Eq $r.Status 'timeout' 'status'; Assert-Eq $r.Rc '-' 'rc is - on timeout'
    Assert-True $r.WatchdogFired 'watchdog fired'
    Assert-Match $r.Line $script:ResultRe 'RESULT line'
    Assert-True ($r.Line.EndsWith(' watchdog_fired=true')) 'watchdog_fired=true present'
    Assert-True ($r.DurMs -ge 2000) "dur_ms covers the deadline ($($r.DurMs))"
    Assert-True ($el -lt 20) "the wrapper returned promptly after the kill ($el s)"
}
Add-Case 't_rc_dash_on_launch_failure' '' {
    $r = Invoke-W -Coll (Join-Path $script:CollDir 'T-missing.ps1')
    Assert-Eq $r.Status 'error' 'status'; Assert-Eq $r.Rc '-' 'rc is - on launch failure'
    Assert-Eq $r.DurMs 0 'dur_ms=0'; Assert-Eq $r.BytesOut 0 'bytes_out=0'; Assert-Eq $r.BytesErr 0 'bytes_err=0'
    $lines = Get-TextLines $r.SidecarPath
    Assert-Match $lines[0] $script:BeginRe 'BEGIN recorded'
    Assert-Match $lines[-1] $script:ResultRe 'RESULT recorded'
    Assert-Match $lines[-1] 'status=error rc=- dur_ms=0 bytes_out=0 bytes_err=0 ' 'launch-failure RESULT'
}
Add-Case 't_byte_counts_exact' '' {
    $inv = [guid]::NewGuid().ToString()
    $r = Invoke-W -Coll (Get-Coll 'T-bytes') -Inv $inv
    Assert-Eq $r.BytesOut 1234 'bytes_out'; Assert-Eq $r.BytesErr 56 'bytes_err'
    $boundary = "--- collector=T-bytes inv=$inv ---`n"
    $b = Get-Bytes $r.FindingsPath
    Assert-Eq $b.Length ($script:Utf8.GetByteCount($boundary) + 1234) 'winenum.txt holds the boundary plus exactly the stdout bytes'
}
Add-Case 't_utf8_no_bom' '' {
    $r = Invoke-W -Coll (Get-Coll 'T-utf8')
    Assert-Eq $r.BytesOut 9 'bytes_out of UTF-8 cafe+e-acute+CJK+LF'
    $b = Get-Bytes $r.FindingsPath
    Assert-True (-not ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)) 'no BOM at the start of winenum.txt'
    $tail = $b[($b.Length - 9)..($b.Length - 1)]
    Assert-Eq (($tail | ForEach-Object { $_.ToString('x2') }) -join '') '636166c3a9e4b8960a' 'collector bytes are UTF-8 on disk'
}
Add-Case 't_params_shim_spaced_path' '' {
    $dir = Join-Path $script:CollDir ("sub dir $([char]0xE9)")
    $c = Get-Coll 'T-params' -Dir $dir
    $r = Invoke-W -Coll $c -Params @{ Alpha = 'x y'; Beta = 7 }
    Assert-Eq $r.Status 'completed' 'status'
    Assert-True ((Get-FindingsText $r).Contains("alpha=x y beta=7`n")) 'named parameters reached the collector through the shim'
}
Add-Case 't_sidecar_control_records_only' '' {
    $r = Invoke-W -Coll (Get-Coll 'T-forged')
    Assert-Eq $r.Status 'completed' 'status'
    $lines = Get-TextLines $r.SidecarPath
    foreach ($l in $lines) {
        Assert-True (($l -cmatch $script:BeginRe) -or ($l -cmatch $script:ResultRe) -or ($l -cmatch $script:SuspRe)) "sidecar line is not a control record: [$l]"
    }
    Assert-True (-not (($lines -join "`n").Contains('Forged'))) 'forged records never reach the sidecar'
    Assert-True ((Get-FindingsText $r).Contains('collector=Forged')) 'the forged text is forwarded to winenum.txt as data'
    Assert-Eq @($lines | Where-Object { $_ -cmatch '^\[RESULT\]' }).Count 1 'exactly one RESULT'
    Assert-Eq @($lines | Where-Object { $_ -cmatch '^\[COLLECTOR-BEGIN\]' }).Count 1 'exactly one BEGIN'
}
Add-Case 't_sidecar_lf_no_bom' '' {
    $r = Invoke-W -Coll (Get-Coll 'T-ok')
    $b = Get-Bytes $r.SidecarPath
    Assert-True (-not ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)) 'no BOM'
    Assert-True (-not ($b -contains 13)) 'no CR byte: records are LF-terminated'
    Assert-Eq $b[$b.Length - 1] 10 'the file ends with LF'
    Assert-True (-not ($b | Where-Object { $_ -gt 127 })) 'the control records are pure ASCII'
}
Add-Case 't_boundary_line_before_child' '' {
    $run = New-Run
    $inv = [guid]::NewGuid().ToString()
    $stem = ConvertTo-ArHostSlug -HostString '10.0.0.7'
    $findings = Join-Path (Join-Path $run $stem) 'winenum.txt'
    $r = Invoke-W -Coll (Get-Coll 'T-peek') -Inv $inv -Run $run -Params @{ Findings = $findings; Stem = ("/$([System.IO.Path]::GetFileName($run))/$stem").TrimStart('/') }
    Assert-Eq $r.Status 'completed' 'status'
    $text = Get-FindingsText $r
    $m = [regex]::Match($text, '(?s)PEEK-BEGIN\n(.*?)PEEK-END\n')
    Assert-True $m.Success 'the collector reported what it saw'
    Assert-Eq $m.Groups[1].Value "--- collector=T-peek inv=$inv ---`n" 'at child start winenum.txt contained exactly the boundary line'
    Assert-True ($text.StartsWith("--- collector=T-peek inv=$inv ---`n")) 'the boundary is the first thing in the file'
}
Add-Case 't_boundary_after_partial_line' '' {
    $run = New-Run
    $r1 = Invoke-W -Coll (Get-Coll 'T-partial') -Run $run
    $inv2 = [guid]::NewGuid().ToString()
    $r2 = Invoke-W -Coll (Get-Coll 'T-ok') -Run $run -Inv $inv2
    $text = Get-FindingsText $r2
    Assert-True ($text.Contains("no-trailing-lf`n--- collector=T-ok inv=$inv2 ---`n")) 'an LF separates a partial last line from the next boundary'
    Assert-True (-not $text.Contains("no-trailing-lf--- collector")) 'the boundary never glues onto a partial line'
}
Add-Case 't_two_runs_one_sidecar' '' {
    $run = New-Run
    $a = Invoke-W -Coll (Get-Coll 'T-ok') -Run $run
    $b = Invoke-W -Coll (Get-Coll 'T-skip') -Run $run
    Assert-Eq $a.SidecarPath $b.SidecarPath 'same host-slug, same sidecar'
    $lines = @(Get-TextLines $a.SidecarPath | Where-Object { $_ -cnotmatch $script:SuspRe })
    Assert-Eq $lines.Count 4 'BEGIN, RESULT, BEGIN, RESULT'
    Assert-Match $lines[0] $script:BeginRe 'line 1'; Assert-Match $lines[1] $script:ResultRe 'line 2'
    Assert-Match $lines[2] $script:BeginRe 'line 3'; Assert-Match $lines[3] $script:ResultRe 'line 4'
    Assert-Eq ([regex]::Match($lines[0], 'inv=(\S+)').Groups[1].Value) $a.Inv 'first pair carries inv A'
    Assert-Eq ([regex]::Match($lines[3], 'inv=(\S+)').Groups[1].Value) $b.Inv 'second pair carries inv B'
    Assert-True ($a.Inv -ne $b.Inv) 'distinct invocation ids'
}
Add-Case 't_single_filestream_sidecar' 'posix' {
    $run = New-Run
    $stem = ConvertTo-ArHostSlug -HostString '10.0.0.7'
    $findings = Join-Path (Join-Path $run $stem) 'winenum.txt'
    $r = Invoke-W -Coll (Get-Coll 'T-peek') -Run $run -Params @{ Findings = $findings; Stem = "$([System.IO.Path]::GetFileName($run))/$stem" }
    $m = [regex]::Match((Get-FindingsText $r), 'FDS sidecar=(\d+) findings=(\d+)')
    Assert-True $m.Success 'the collector counted the wrapper process descriptors'
    Assert-Eq $m.Groups[1].Value '1' 'wrapper-results.log is open exactly once in the wrapper process'
    Assert-Eq $m.Groups[2].Value '1' 'winenum.txt is open exactly once (the boundary append handle is closed)'
}
Add-Case 't_env_scrub_removes_control_plane' '' {
    $set = @{
        ARANUM_INVOCATION_ID = 'parent-inv'; ARANUM_RESULT_FD = '7'; ARANUM_DIAG_FD = '8'
        ARANUM_RUN_DIR = 'parent-run'; ARANUM_WRAPPER_HOST = 'parent-host'
    }
    $r = Use-Env $set { Invoke-W -Coll (Get-Coll 'T-env') }
    $t = Get-FindingsText $r
    foreach ($n in $set.Keys) { Assert-True ($t.Contains("ENV $n=<unset>")) "$n must not reach the collector" }
    Assert-Eq $r.Status 'completed' 'status'
}
Add-Case 't_env_scrub_preserves_gate_vars' '' {
    $set = @{ ARANUM_IMDS_PROBE = '1'; ARANUM_ALLOW_DOMAIN_READS = '1'; ARANUM_WRITE_ENABLED = '1'; T_KEEP = 'keepme' }
    $r = Use-Env $set { Invoke-W -Coll (Get-Coll 'T-env') }
    $t = Get-FindingsText $r
    foreach ($n in $set.Keys) { Assert-True ($t.Contains("ENV $n=$($set[$n])")) "$n must reach the collector unchanged" }
}
Add-Case 't_host_env_fallback_and_param_wins' '' {
    $run = New-Run
    $coll = Get-Coll 'T-ok'
    $r1 = Use-Env @{ ARANUM_WRAPPER_HOST = 'EnvHost.Example' } {
        Invoke-WrappedCollector -CollectorPath $coll -InvocationId ([guid]::NewGuid().ToString()) -RunDir $run -NoForward
    }
    Assert-Eq $r1.HostSlug 'envhost.example' 'ARANUM_WRAPPER_HOST is the fallback'
    Assert-Match (Get-TextLines $r1.SidecarPath)[0] 'host=EnvHost\.Example ts=' 'BEGIN host= is the env value as given'
    $r2 = Use-Env @{ ARANUM_WRAPPER_HOST = 'EnvHost.Example' } { Invoke-W -Coll $coll -TargetHostName 'param.example' -Run $run }
    Assert-Eq $r2.HostSlug 'param.example' 'the parameter wins over the environment'
    $threw = $false
    try {
        Use-Env @{ ARANUM_WRAPPER_HOST = $null } {
            Invoke-WrappedCollector -CollectorPath $coll -InvocationId ([guid]::NewGuid().ToString()) -RunDir $run -NoForward
        } | Out-Null
    } catch { $threw = ($_.FullyQualifiedErrorId -like 'ArRefused*') }
    Assert-True $threw 'no host at all is refused'
}
Add-Case 't_host_slug_directory' '' {
    $run = New-Run
    $coll = Get-Coll 'T-ok'
    $r = Invoke-W -Coll $coll -TargetHostName 'Host%2ENAME' -Run $run
    Assert-True (Test-Path -LiteralPath (Join-Path (Join-Path $run 'host.name') 'wrapper-results.log')) 'an encoded host maps to the decoded, case-folded slug directory'
    $r = Invoke-W -Coll $coll -TargetHostName 'UPPER.Example.COM' -Run $run
    Assert-True (Test-Path -LiteralPath (Join-Path (Join-Path $run 'upper.example.com') 'wrapper-results.log')) 'a domain host maps to a lower-case directory'
    $v6 = '[fe80:0:0:0:0:0:0:1%eth0]'
    $r = Invoke-W -Coll $coll -TargetHostName $v6 -Run $run
    $want = '%5bfe80%3a0%3a0%3a0%3a0%3a0%3a0%3a1%25eth0%5d'
    Assert-Eq $r.HostSlug $want 'an ipv6 literal is percent-encoded, the zone separator is not decoded'
    Assert-Match (Get-TextLines $r.SidecarPath)[0] ('host=' + [regex]::Escape($v6) + ' ts=') 'BEGIN host= carries the literal as given'
}
Add-Case 't_timeout_kills_tree' '' {
    $run = New-Run
    $pf = Join-Path $run 'gpid.txt'
    $r = Invoke-W -Coll (Get-Coll 'T-grandchild') -Timeout 8 -Run $run -Params @{ PidFile = $pf }
    Assert-Eq $r.Status 'timeout' 'status'
    if (-not (Test-Path -LiteralPath $pf)) { Fail 'the collector never recorded its grandchild pid (host too slow for the 8 s deadline)' }
    $gp = [int]([System.IO.File]::ReadAllText($pf).Trim())
    Assert-True (Wait-PidDead $gp 12) "the grandchild ($gp) must be dead after a timeout"
}
Add-Case 't_scratch_confined_and_cleaned' '' {
    $run = New-Run
    $r = Invoke-W -Coll (Get-Coll 'T-params') -Run $run -Params @{ Alpha = 'a'; Beta = 1 }
    $top = @(Get-ChildItem -LiteralPath $run -Force | ForEach-Object { $_.Name })
    Assert-Eq ($top -join ',') $r.HostSlug 'only the host-slug directory remains in RunDir (no .wrap-* scratch left)'
    $inner = @(Get-ChildItem -LiteralPath (Join-Path $run $r.HostSlug) -Force | ForEach-Object { $_.Name } | Sort-Object)
    Assert-Eq ($inner -join ',') 'winenum.txt,wrapper-results.log' 'only the two evidence files'
    $run2 = New-Run
    $r2 = Invoke-W -Coll (Get-Coll 'T-params') -Run $run2 -Params @{ Alpha = 'a'; Beta = 1 } -Extra @{ KeepIo = $true }
    $kept = @(Get-ChildItem -LiteralPath $run2 -Force -Directory | Where-Object { $_.Name -like '.wrap-*' })
    Assert-Eq $kept.Count 1 '-KeepIo keeps one .wrap-* scratch directory'
    Assert-Eq $kept[0].Name ".wrap-T-params.$($r2.Inv)" 'scratch is named .wrap-<slug>.<inv>, inside the driver sweep family'
    Assert-True (Test-Path -LiteralPath (Join-Path $kept[0].FullName 'shim.ps1')) 'the shim was written there'
}
Add-Case 't_script_exit_codes' '' {
    $coll = Get-Coll 'T-ok'
    $inv = [guid]::NewGuid().ToString()
    $run = New-Run
    $base = @('-CollectorPath', $coll, '-InvocationId', $inv, '-RunDir', $run)
    $ok = Use-Env @{ ARANUM_RUN_DIR = $null; ARANUM_WRAPPER_HOST = $null; ARANUM_INVOCATION_ID = $null } { Invoke-WScript ($base + @('-Host', '10.0.0.7')) }
    Assert-Eq $ok.Exit 0 'a recorded run exits 0'
    Assert-True ($ok.Err.Contains('err')) 'the collector stderr is forwarded to the wrapper stderr'
    $sc = Join-Path (Join-Path $run '10.0.0.7') 'wrapper-results.log'
    Assert-Match ((Get-TextLines $sc)[-1]) $script:ResultRe 'RESULT recorded'
    $refusals = @(
        @('missing RunDir', @('-CollectorPath', $coll, '-InvocationId', $inv, '-RunDir', (Join-Path $script:WorkDir 'does-not-exist'), '-Host', '10.0.0.7')),
        @('device-name host', @('-CollectorPath', $coll, '-InvocationId', $inv, '-RunDir', $run, '-Host', 'CON')),
        @('invalid host', @('-CollectorPath', $coll, '-InvocationId', $inv, '-RunDir', $run, '-Host', 'a b')),
        @('compressed ipv6', @('-CollectorPath', $coll, '-InvocationId', $inv, '-RunDir', $run, '-Host', '[fe80::1]')),
        @('bad uuid', @('-CollectorPath', $coll, '-InvocationId', 'not-a-uuid', '-RunDir', $run, '-Host', '10.0.0.9')),
        @('bad slug', @('-CollectorPath', (Get-Coll 'T-ok' -Dir (Join-Path $script:WorkDir 'bad')).Replace('T-ok', 'T-ok x'), '-InvocationId', $inv, '-RunDir', $run, '-Host', '10.0.0.9'))
    )
    foreach ($row in $refusals) {
        $x = Use-Env @{ ARANUM_RUN_DIR = $null; ARANUM_WRAPPER_HOST = $null; ARANUM_INVOCATION_ID = $null } { Invoke-WScript $row[1] }
        Assert-Eq $x.Exit 3 ("refusal [{0}] exits 3" -f $row[0])
        Assert-True ($x.Err -match 'refused') ("refusal [{0}] says why on stderr" -f $row[0])
    }
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $run '10.0.0.9'))) 'a refused run creates nothing'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $run 'con'))) 'a refused device-name host creates nothing'
}
Add-Case 't_script_exit_5_record_failed' '' {
    $noenv = @{ ARANUM_RUN_DIR = $null; ARANUM_WRAPPER_HOST = $null; ARANUM_INVOCATION_ID = $null }
    # Positive control: the marker collector DOES leave its marker when it is launched.
    $runOk = New-Run
    $c = Use-Env $noenv {
        Invoke-WScript @('-CollectorPath', (Get-Coll 'T-marker'), '-InvocationId', [guid]::NewGuid().ToString(), '-RunDir', $runOk, '-Host', '10.0.0.7')
    }
    Assert-Eq $c.Exit 0 'control run exits 0'
    Assert-True (Test-Path -LiteralPath (Join-Path $runOk 'collector-ran.txt')) 'control: the marker collector writes its marker when launched'
    # Failure: the sidecar path is a directory, so no record can be written.
    $run = New-Run
    $stem = ConvertTo-ArHostSlug -HostString '10.0.0.7'
    [void][System.IO.Directory]::CreateDirectory((Join-Path (Join-Path $run $stem) 'wrapper-results.log'))
    $x = Use-Env $noenv {
        Invoke-WScript @('-CollectorPath', (Get-Coll 'T-marker'), '-InvocationId', [guid]::NewGuid().ToString(), '-RunDir', $run, '-Host', '10.0.0.7')
    }
    Assert-Eq $x.Exit 5 'a sidecar that cannot be opened exits 5'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $run 'collector-ran.txt'))) 'the collector was NOT launched when no record can be written'
}
Add-Case 't_script_exit_4_forward_failed' '' {
    $run = New-Run
    $stem = ConvertTo-ArHostSlug -HostString '10.0.0.7'
    [void][System.IO.Directory]::CreateDirectory((Join-Path (Join-Path $run $stem) 'winenum.txt'))
    $x = Use-Env @{ ARANUM_RUN_DIR = $null; ARANUM_WRAPPER_HOST = $null; ARANUM_INVOCATION_ID = $null } {
        Invoke-WScript @('-CollectorPath', (Get-Coll 'T-ok'), '-InvocationId', [guid]::NewGuid().ToString(), '-RunDir', $run, '-Host', '10.0.0.7')
    }
    Assert-Eq $x.Exit 4 'a findings stream that cannot be opened exits 4 (record written, forwarding failed)'
    $lines = Get-TextLines (Join-Path (Join-Path $run $stem) 'wrapper-results.log')
    Assert-Match $lines[-1] 'status=error rc=- dur_ms=0 bytes_out=0 bytes_err=0 ' 'the failure is still recorded as a launch-failure RESULT'
}
Add-Case 't_win32_backend_refused_off_windows' 'posix' {
    $x = Use-Env @{ ARANUM_RUN_DIR = $null; ARANUM_WRAPPER_HOST = $null; ARANUM_INVOCATION_ID = $null } {
        Invoke-WScript @('-CollectorPath', (Get-Coll 'T-ok'), '-InvocationId', [guid]::NewGuid().ToString(), '-RunDir', (New-Run), '-Host', '10.0.0.7', '-LaunchBackend', 'Win32')
    }
    Assert-Eq $x.Exit 3 'the Win32 backend is refused (exit 3) off Windows instead of silently degrading'
}

# ======================= Windows-only cases (Win32 launch path; UNEXECUTED by the author) ======

Add-Case 't_child_suspended_before_resume' 'windows' {
    $run = New-Run
    $inv = [guid]::NewGuid().ToString()
    $sidecar = Join-Path (Join-Path $run (ConvertTo-ArHostSlug -HostString '10.0.0.7')) 'wrapper-results.log'
    $script:Obs = $null
    $hook = {
        param($ChildPid)
        $fs = New-Object System.IO.FileStream($sidecar, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs)
        $txt = $sr.ReadToEnd(); $sr.Dispose()
        $th = @((Get-Process -Id $ChildPid).Threads)
        $susp = @($th | Where-Object { $_.ThreadState -eq 'Wait' -and $_.WaitReason -eq 'Suspended' })
        $script:Obs = @{ Text = $txt; Threads = $th.Count; Suspended = $susp.Count }
    }
    $r = Invoke-W -Coll (Get-Coll 'T-ok') -Inv $inv -Run $run -Extra @{ OnChildSuspended = $hook }
    Assert-Eq $r.Status 'completed' 'status'
    Assert-True ($null -ne $script:Obs) 'the hook ran before ResumeThread'
    Assert-True ($script:Obs.Text.Contains("child-suspended inv=$inv`n")) 'child-suspended was already on disk when the hook ran'
    Assert-True ($script:Obs.Threads -gt 0 -and $script:Obs.Suspended -eq $script:Obs.Threads) 'every child thread was in the Suspended wait state at that moment'
    $lines = Get-TextLines $r.SidecarPath
    $iB = [array]::FindIndex($lines, [Predicate[string]] { param($l) $l -cmatch $script:BeginRe })
    $iS = [array]::FindIndex($lines, [Predicate[string]] { param($l) $l -ceq "child-suspended inv=$inv" })
    $iR = [array]::FindIndex($lines, [Predicate[string]] { param($l) $l -cmatch $script:ResultRe })
    Assert-True (($iB -ge 0) -and ($iS -gt $iB) -and ($iR -gt $iS)) "order BEGIN < child-suspended < RESULT ($iB,$iS,$iR)"
    Assert-True ((Get-FindingsText $r).Contains("out-line`n")) 'the collector ran after the resume'
}
Add-Case 't_create_breakaway_from_job' 'windows' {
    $r = Invoke-W -Coll (Get-Coll 'T-jobinfo')
    Assert-Eq $r.Status 'completed' 'status'
    $m = [regex]::Match((Get-FindingsText $r), 'JOB inJob=(\w+) ok=(\w+) pid=(\d+) ids=([\d,]*)')
    Assert-True $m.Success 'the collector reported its job membership'
    Assert-Eq $m.Groups[1].Value 'True' 'the child is in a job'
    $ids = @($m.Groups[4].Value.Split(',') | Where-Object { $_ })
    Assert-True ($ids -contains $m.Groups[3].Value) 'the child is in the job it queried'
    Assert-True (-not ($ids -contains [string]$PID)) 'the wrapper process is NOT in that job: the child belongs to the wrapper job object only'
    Assert-True $r.JobAssigned 'the wrapper reports the child was assigned to its job'
}
Add-Case 't_exit_code_unsigned' 'windows' {
    $r = Invoke-W -Coll (Get-Coll 'T-exit-neg1')
    Assert-Eq $r.Status 'error' 'status'; Assert-Eq $r.Rc '4294967295' 'a DWORD exit code is reported unsigned'
}
Add-Case 't_job_orphan_reaped_on_normal_exit' 'windows' {
    $run = New-Run
    $pf = Join-Path $run 'gpid.txt'
    $r = Invoke-W -Coll (Get-Coll 'T-orphan') -Run $run -Params @{ PidFile = $pf }
    Assert-Eq $r.Status 'completed' 'status'
    $gp = [int]([System.IO.File]::ReadAllText($pf).Trim())
    Assert-True (Wait-PidDead $gp 12) "the orphaned grandchild ($gp) is reaped by KILL_ON_JOB_CLOSE"
}
Add-Case 't_job_disabled_falls_back_to_tree_kill' 'windows' {
    $run = New-Run
    $pf = Join-Path $run 'gpid.txt'
    $r = Invoke-W -Coll (Get-Coll 'T-grandchild') -Timeout 8 -Run $run -Params @{ PidFile = $pf } -Extra @{ DisableJobObject = $true }
    Assert-Eq $r.Status 'timeout' 'status'
    Assert-True (-not $r.JobAssigned) 'no job was used'
    $gp = [int]([System.IO.File]::ReadAllText($pf).Trim())
    Assert-True (Wait-PidDead $gp 12) 'the CIM tree-walk fallback killed the grandchild'
}

# ------------------------------------------- runner -------------------------------------------
$selected = @($script:Tests)
if ($Case) {
    $want = @($Case | ForEach-Object { $_ -split ',' } | Where-Object { $_ })    # `-File ... -Case a,b` arrives as one string
    $selected = @($script:Tests | Where-Object { $want -contains $_.Id })
}
$out = [System.Console]::Out
$err = [System.Console]::Error
$out.WriteLine('TAP version 13')
$out.WriteLine("1..$($selected.Count)")
$n = 0
$failed = 0
foreach ($t in $selected) {
    $n++
    $err.WriteLine("=== case $($t.Id):")
    $skip = $null
    switch ($t.Needs) {
        'windows' { if (-not $script:OnWin) { $skip = 'needs-windows (CreateProcessW / Job Object path)' } }
        'posix'   { if ($script:OnWin) { $skip = 'needs-posix (/proc, Portable backend)' } }
    }
    if ($skip) { $out.WriteLine("ok $n - $($t.Id) # SKIP $skip"); $err.WriteLine("  skipped: $skip"); continue }
    try {
        $null = & $t.Body
        $out.WriteLine("ok $n - $($t.Id)")
    } catch {
        $m = $_.Exception.Message
        if ($m -like 'SKIP: *') {
            $reason = $m.Substring(6)
            $out.WriteLine("ok $n - $($t.Id) # SKIP $reason")
            $err.WriteLine("  skipped: $reason")
        } else {
            $failed++
            $out.WriteLine("not ok $n - $($t.Id)")
            $err.WriteLine("  FAIL: $m")
            $err.WriteLine("  at: $($_.InvocationInfo.PositionMessage -replace "`r?`n", ' | ')")
        }
    }
}
$out.Flush()
if (-not $Keep) { try { Remove-Item -LiteralPath $script:WorkDir -Recurse -Force -ErrorAction SilentlyContinue } catch { } }
exit $(if ($failed -gt 0) { 1 } else { 0 })
