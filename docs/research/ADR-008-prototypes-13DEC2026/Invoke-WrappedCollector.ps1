#Requires -Version 5.1
<#
.SYNOPSIS
    ADR-008 s2.6 (Windows mirror) - authoritative [RESULT] wrapper for one host-enum collector.
    DESIGN DRAFT (R2). Parsed and unit-checked for pure logic on pwsh 7 / Linux only; the launch,
    Job Object and encoding paths have NOT been executed on Windows. See R2-report.md.

.DESCRIPTION
    Fixes Codex round-1 findings against ADR-007:
      C-03  Start-Process WITHOUT -Wait; deadline enforced by Process.WaitForExit(ms).
      C-05  Explicit 18-entry basename->slug table; slug == preserved-case basename sans ".ps1".
      P-02  Launch via an explicit host executable with -NoProfile -NonInteractive
            -ExecutionPolicy Bypass -File; UTF-8 forced inside the child BEFORE the collector runs.
      P-03  Collector is assigned to a Job Object (KILL_ON_JOB_CLOSE); timeout = TerminateJobObject.
            Fallback = CIM parent->child walk. Job is also closed on normal exit (reaps orphans).
      C-02  (Windows half) "timeout" is decided ONLY by $watchdogFired; exit 124/137 never imply it.
      C-04  [RESULT] goes to a wrapper-only sidecar file, never into the collector's stdout stream.
      C-06/C-07  All files live in $env:ARANUM_RUN_DIR\collector-io (never $env:TEMP), and are
            removed in a finally block.

    The wrapper itself never launches anything through cmd.exe, never uses -EncodedCommand, and
    never touches AMSI/ETW.

.PARAMETER CollectorPath      Absolute or relative path to the collector .ps1.
.PARAMETER TimeoutSecs        Per-collector deadline (default 60).
.PARAMETER Slug               Optional. Must equal the registry slug for the basename (case-insensitive).
.PARAMETER CollectorParameters Named parameters for the collector (Shim mode only; passed via a JSON file).
.PARAMETER CollectorArguments Raw argument tokens (Direct mode only).
.PARAMETER LaunchMode         Shim (default; forces UTF-8 in the child) | Direct (literal -File <collector>).
.PARAMETER ChildHost          WindowsPowerShell (default, powershell.exe 5.1) | Pwsh.
.PARAMETER RunDir             Defaults to $env:ARANUM_RUN_DIR. Must exist. Never falls back to $env:TEMP.
.PARAMETER NoForward          Do not copy collector stdout/stderr to this process's stdout/stderr.
.PARAMETER KeepIo             Keep the per-invocation files (debugging / tests only).
.PARAMETER DisableJobObject   Test hook: force the CIM process-tree fallback.
.PARAMETER SidecarName        File name of the wrapper-only result sidecar inside RunDir.

    Wrapper exit codes when run as a script:
      0 record durably written, streams forwarded
      3 refused before launch (bad RunDir / slug / path charset); NO record written
      4 record written but forwarding collector output failed
      5 record could NOT be written (driver must treat the collector as "wrapper bypass")
#>
[CmdletBinding()]
param(
    [string]$CollectorPath,
    [ValidateRange(1, 86400)][int]$TimeoutSecs = 60,
    [string]$Slug,
    [hashtable]$CollectorParameters,
    [string[]]$CollectorArguments,
    [ValidateSet('Shim', 'Direct')][string]$LaunchMode = 'Shim',
    [ValidateSet('WindowsPowerShell', 'Pwsh')][string]$ChildHost = 'WindowsPowerShell',
    [string]$RunDir = $env:ARANUM_RUN_DIR,
    [switch]$NoForward,
    [switch]$KeepIo,
    [switch]$DisableJobObject,
    [string]$SidecarName = 'wrapper-results.log'
)

# ---------------------------------------------------------------------------------------------
# C-05: explicit Windows basename -> slug table (18 entries). Slug IS the preserved-case basename
# sans ".ps1". Linux slugs stay lowercase/dash-separated because Linux basenames already are.
# Lookup is case-insensitive (PowerShell hashtables are), the VALUE is the canonical emitted slug.
# ---------------------------------------------------------------------------------------------
$script:ArSlugTable = @{
    'Get-ADCSMisconfig.ps1'       = 'Get-ADCSMisconfig'
    'Get-AlwaysInstallElevated.ps1' = 'Get-AlwaysInstallElevated'
    'Get-DPAPIBlobs.ps1'          = 'Get-DPAPIBlobs'
    'Get-GPPCPassword.ps1'        = 'Get-GPPCPassword'
    'Get-LAPSPassword.ps1'        = 'Get-LAPSPassword'
    'Get-NamedPipes.ps1'          = 'Get-NamedPipes'
    'Get-PetitPotamSignals.ps1'   = 'Get-PetitPotamSignals'
    'Get-PrintNightmare.ps1'      = 'Get-PrintNightmare'
    'Get-ScheduledTasks.ps1'      = 'Get-ScheduledTasks'
    'Get-ServiceMisconfig.ps1'    = 'Get-ServiceMisconfig'
    'Get-StoredCreds.ps1'         = 'Get-StoredCreds'
    'Get-ThickClientEnum.ps1'     = 'Get-ThickClientEnum'
    'Get-TokenPrivileges.ps1'     = 'Get-TokenPrivileges'
    'Get-UnquotedServices.ps1'    = 'Get-UnquotedServices'
    'Get-WritablePathDirs.ps1'    = 'Get-WritablePathDirs'
    'Invoke-HostPosture.ps1'      = 'Invoke-HostPosture'
    'Invoke-PrivEscEnum.ps1'      = 'Invoke-PrivEscEnum'
    'Test-CoercedAuth.ps1'        = 'Test-CoercedAuth'
}
# Union slug charset for the [RESULT] grammar (Linux + Windows). Windows slugs are ^[A-Za-z][A-Za-z0-9-]*$.
$script:ArSlugRegex = '^[A-Za-z0-9][A-Za-z0-9._-]*$'

# Embedded shim: runs INSIDE the child. It is dot-sourced-equivalent to `-File <collector>`:
# an explicit `exit N` in the collector terminates this process with N; normal completion -> 0;
# a script-terminating error -> 1 (about_PowerShell_exe, -File). That keeps the exit-code contract
# byte-identical to launching the collector directly, which an `& $collector` call would NOT
# (stale $LASTEXITCODE from native commands). ASCII only (5.1 reads BOM-less files as ANSI).
$script:ArShimText = @'
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ArCollector,
    [string]$ArParamsFile
)
$ProgressPreference = 'SilentlyContinue'
$ArUtf8 = New-Object System.Text.UTF8Encoding($false)
try { [Console]::OutputEncoding = $ArUtf8 } catch {
    try {
        $ArOut = New-Object System.IO.StreamWriter([Console]::OpenStandardOutput(), $ArUtf8)
        $ArOut.AutoFlush = $true
        [Console]::SetOut($ArOut)
        $ArErr = New-Object System.IO.StreamWriter([Console]::OpenStandardError(), $ArUtf8)
        $ArErr.AutoFlush = $true
        [Console]::SetError($ArErr)
    } catch { }
}
try { $OutputEncoding = $ArUtf8 } catch { }
$ArSplat = @{}
if ($ArParamsFile) {
    $ArObj = [System.IO.File]::ReadAllText($ArParamsFile, $ArUtf8) | ConvertFrom-Json
    foreach ($ArP in $ArObj.PSObject.Properties) { $ArSplat[$ArP.Name] = $ArP.Value }
}
. $ArCollector @ArSplat
exit 0
'@

# --------------------------------------- pure helpers ----------------------------------------

function Get-ArCollectorSlug {
    <# Returns the canonical slug for a collector path, or $null if the basename is unusable. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path, [string]$SlugOverride)
    $file = [System.IO.Path]::GetFileName($Path)
    $slug = $null
    if ($script:ArSlugTable.ContainsKey($file)) {
        $slug = [string]$script:ArSlugTable[$file]          # canonical case from the table
    } else {
        $slug = [System.IO.Path]::GetFileNameWithoutExtension($file)   # unregistered: preserved basename
    }
    if ($SlugOverride -and ($SlugOverride -ine $slug)) { return $null } # override may only restate it
    if ($slug -notmatch $script:ArSlugRegex) { return $null }
    return $slug
}

function ConvertTo-ArWinArg {
    <# CommandLineToArgvW-compatible quoting of ONE argument (Start-Process -ArgumentList does not quote). #>
    param([AllowEmptyString()][string]$Arg)
    if ($Arg.Length -gt 0 -and $Arg -notmatch '[\s"]') { return $Arg }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bs = 0
    foreach ($ch in $Arg.ToCharArray()) {
        if ($ch -eq [char]92) { $bs++ }
        elseif ($ch -eq [char]34) { [void]$sb.Append('\' * ($bs * 2 + 1)); [void]$sb.Append('"'); $bs = 0 }
        else { if ($bs -gt 0) { [void]$sb.Append('\' * $bs); $bs = 0 }; [void]$sb.Append($ch) }
    }
    if ($bs -gt 0) { [void]$sb.Append('\' * ($bs * 2)) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Get-ArCollectorStatus {
    <# The ONLY place status is decided. WatchdogFired is the sole source of "timeout" (C-02). #>
    [CmdletBinding()]
    param([bool]$WatchdogFired, $ExitCode, [bool]$LaunchFailed)
    if ($LaunchFailed)   { return @{ Status = 'error'; Rc = '-' } }
    if ($WatchdogFired)  { return @{ Status = 'timeout'; Rc = '-' } }
    if ($null -eq $ExitCode) { return @{ Status = 'error'; Rc = '-' } }   # never [int]$null -> 0
    $ec = [int]$ExitCode
    $rc = [string][BitConverter]::ToUInt32([BitConverter]::GetBytes($ec), 0)  # unsigned: '-' stays unambiguous
    if ($ec -eq 0)  { return @{ Status = 'completed'; Rc = $rc } }
    if ($ec -eq 77) { return @{ Status = 'skipped_not_applicable'; Rc = $rc } }
    return @{ Status = 'error'; Rc = $rc }
}

function Format-ArResultLine {
    param([string]$Slug, [string]$Status, [string]$Rc, [int64]$DurMs, [int64]$BytesOut, [int64]$BytesErr)
    $ic = [System.Globalization.CultureInfo]::InvariantCulture
    # exactly one ASCII space between fields (P-01); terminator added by the writer
    return [string]::Format($ic, '[RESULT] collector={0} status={1} rc={2} dur_ms={3} bytes_out={4} bytes_err={5} record_version=1',
        $Slug, $Status, $Rc, $DurMs, $BytesOut, $BytesErr)
}

function Get-ArFileLength {
    param([string]$Path)
    try { return (New-Object System.IO.FileInfo $Path).Length } catch { return 0 }   # fresh FileInfo: no cached length
}

function Wait-ArFileSettle {
    <# Bounded (<=1 s) wait until the redirect files stop growing. Cheap insurance: Process.WaitForExit(int) documents
       that asynchronously-copied redirected output may lag the return; we do not rely on which Start-Process
       implementation (5.1 vs 7.x) copies directly or asynchronously. Called only AFTER the tree is dead. #>
    param([string[]]$Path)
    $prev = -1L
    for ($i = 0; $i -lt 40; $i++) {
        $now = 0L; foreach ($p in $Path) { $now += [int64](Get-ArFileLength $p) }
        if ($now -eq $prev) { return }
        $prev = $now
        Start-Sleep -Milliseconds 25
    }
}

function Get-ArLastClaim {
    param([string]$Path)
    $prefix = '##COLLECTOR-CLAIM## '
    $last = $null
    try {
        $enc = New-Object System.Text.UTF8Encoding($false)
        foreach ($l in [System.IO.File]::ReadLines($Path, $enc)) {
            if ($l.StartsWith($prefix, [System.StringComparison]::Ordinal)) { $last = $l }
        }
    } catch { }
    if ($null -ne $last) {
        $last = $last.Substring($prefix.Length) -replace '[\x00-\x1F\x7F]', '?'
        if ($last.Length -gt 512) { $last = $last.Substring(0, 512) }
    }
    return $last
}

function Write-ArAppendLine {
    <# Single-write append of one UTF-8 (no BOM) LF-terminated line; flush-to-disk; bounded retry. #>
    param([string]$Path, [string]$Line)
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Line + "`n")
    for ($i = 0; $i -lt 5; $i++) {
        try {
            $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
            try { $fs.Write($bytes, 0, $bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
            return $true
        } catch [System.IO.IOException] { Start-Sleep -Milliseconds 50 }
    }
    return $false
}

function Copy-ArFileToStdStream {
    <# Byte-exact forward (no re-encoding) of a captured file to this process's stdout/stderr handle. #>
    param([string]$Path, [ValidateSet('out', 'err')][string]$Which)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $dst = if ($Which -eq 'out') { [Console]::OpenStandardOutput() } else { [Console]::OpenStandardError() }
    $src = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try { $src.CopyTo($dst); $dst.Flush() } finally { $src.Dispose() }
}

# ------------------------------------ Job Object (P-03) ---------------------------------------
# In-memory P/Invoke via Reflection.Emit: no csc.exe, nothing written to %TEMP% (Add-Type on 5.1
# compiles through csc into %TEMP%, which would violate the no-write invariant). Works on 5.1 and 7.

function Initialize-ArJobApi {
    if ($script:ArJobApi) { return $script:ArJobApi }
    $an  = New-Object System.Reflection.AssemblyName 'AranumJobApi'
    # Static AssemblyBuilder.DefineDynamicAssembly: listed for .NET Framework 4.5-4.8 AND .NET Core/5+.
    # (AppDomain.DefineDynamicAssembly, the classic PSReflect form, does NOT exist on .NET 5+/pwsh 7.)
    $asm = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($an, [System.Reflection.Emit.AssemblyBuilderAccess]::Run)
    $mod = $asm.DefineDynamicModule('AranumJobApi')
    $tb  = $mod.DefineType('Aranum.Kernel32', 'Public,Abstract,Sealed')
    $defs = @(
        @('CreateJobObjectW',         [IntPtr], [Type[]]@([IntPtr], [string])),
        @('SetInformationJobObject',  [bool],   [Type[]]@([IntPtr], [int], [IntPtr], [uint32])),
        @('AssignProcessToJobObject', [bool],   [Type[]]@([IntPtr], [IntPtr])),
        @('TerminateJobObject',       [bool],   [Type[]]@([IntPtr], [uint32])),
        @('CloseHandle',              [bool],   [Type[]]@([IntPtr]))
    )
    foreach ($d in $defs) {
        $mb = $tb.DefinePInvokeMethod($d[0], 'kernel32.dll', 'Public,Static,PinvokeImpl',
            [System.Reflection.CallingConventions]::Standard, $d[1], $d[2],
            [System.Runtime.InteropServices.CallingConvention]::Winapi, [System.Runtime.InteropServices.CharSet]::Unicode)
        $mb.SetImplementationFlags([System.Reflection.MethodImplAttributes]::PreserveSig)   # return BOOL, not HRESULT-throw
    }
    $script:ArJobApi = $tb.CreateType()
    return $script:ArJobApi
}

function New-ArJob {
    <# Unnamed job with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000). Returns handle or [IntPtr]::Zero. #>
    $api = Initialize-ArJobApi
    $h = $api::CreateJobObjectW([IntPtr]::Zero, $null)
    if ($h -eq [IntPtr]::Zero) { return [IntPtr]::Zero }
    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION: 144 bytes on x64, 112 on x86; LimitFlags is a DWORD at offset 16 on both.
    $size = if ([IntPtr]::Size -eq 8) { 144 } else { 112 }
    $buf = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($size)
    try {
        [System.Runtime.InteropServices.Marshal]::Copy((New-Object byte[] $size), 0, $buf, $size)
        [System.Runtime.InteropServices.Marshal]::WriteInt32($buf, 16, 0x2000)
        $ok = $api::SetInformationJobObject($h, 9, $buf, [uint32]$size)   # 9 = JobObjectExtendedLimitInformation
    } finally { [System.Runtime.InteropServices.Marshal]::FreeHGlobal($buf) }
    if (-not $ok) { [void]$api::CloseHandle($h); return [IntPtr]::Zero }
    return $h
}

function Stop-ArProcessTree {
    <# Fallback when no Job Object could be used. Snapshot parent->child map once, kill leaves first.
       PID-reuse guard: a child may not be older than its parent. #>
    param([int]$RootPid)
    $all = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    $kids = @{}
    foreach ($p in $all) {
        $k = [int]$p.ParentProcessId
        if (-not $kids.ContainsKey($k)) { $kids[$k] = New-Object System.Collections.ArrayList }
        [void]$kids[$k].Add($p)
    }
    $root = $all | Where-Object { [int]$_.ProcessId -eq $RootPid } | Select-Object -First 1
    $order = New-Object System.Collections.ArrayList
    $seen = @{}
    $q = New-Object System.Collections.Queue
    $q.Enqueue(@{ Pid = $RootPid; Born = $(if ($root) { $root.CreationDate } else { $null }) })
    while ($q.Count -gt 0) {
        $cur = $q.Dequeue()
        if ($seen.ContainsKey([int]$cur.Pid)) { continue }
        $seen[[int]$cur.Pid] = $true
        [void]$order.Add([int]$cur.Pid)
        if ($kids.ContainsKey([int]$cur.Pid)) {
            foreach ($c in $kids[[int]$cur.Pid]) {
                if ($cur.Born -and $c.CreationDate -and ($c.CreationDate -lt $cur.Born)) { continue }
                $q.Enqueue(@{ Pid = [int]$c.ProcessId; Born = $c.CreationDate })
            }
        }
    }
    $order.Reverse()
    foreach ($id in $order) { try { Stop-Process -Id $id -Force -ErrorAction Stop } catch { } }
}

# ------------------------------------------ main ---------------------------------------------

function Invoke-WrappedCollector {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$CollectorPath,
        [ValidateRange(1, 86400)][int]$TimeoutSecs = 60,
        [string]$Slug,
        [hashtable]$CollectorParameters,
        [string[]]$CollectorArguments,
        [ValidateSet('Shim', 'Direct')][string]$LaunchMode = 'Shim',
        [ValidateSet('WindowsPowerShell', 'Pwsh')][string]$ChildHost = 'WindowsPowerShell',
        [string]$RunDir = $env:ARANUM_RUN_DIR,
        [switch]$NoForward,
        [switch]$KeepIo,
        [switch]$DisableJobObject,
        [string]$SidecarName = 'wrapper-results.log'
    )
    $ErrorActionPreference = 'Stop'

    # ---- preconditions that REFUSE (no record, caller maps to exit 3) -------------------------
    if ([string]::IsNullOrEmpty($RunDir) -or -not (Test-Path -LiteralPath $RunDir -PathType Container)) {
        throw 'ARANUM_RUN_DIR is unset or not an existing directory (the wrapper never falls back to %TEMP%).'
    }
    $RunDir = (Resolve-Path -LiteralPath $RunDir).ProviderPath
    $slugResolved = Get-ArCollectorSlug -Path $CollectorPath -SlugOverride $Slug
    if (-not $slugResolved) { throw "Collector basename/slug is not an allowed slug: '$CollectorPath' / '$Slug'." }

    $id       = '{0}.{1}' -f [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfff'), ([guid]::NewGuid().ToString('N').Substring(0, 8))
    $ioDir    = Join-Path $RunDir 'collector-io'
    $sidecar  = Join-Path $RunDir $SidecarName
    [void][System.IO.Directory]::CreateDirectory($ioDir)
    $fOut = Join-Path $ioDir "$slugResolved.$id.stdout"
    $fErr = Join-Path $ioDir "$slugResolved.$id.stderr"
    $fIn  = Join-Path $ioDir "$slugResolved.$id.stdin"      # empty: collector sees EOF, never the operator's console
    $fShim = Join-Path $ioDir "$slugResolved.$id.shim.ps1"
    $fPrm = Join-Path $ioDir "$slugResolved.$id.params.json"

    $r = [ordered]@{
        Slug = $slugResolved; Status = 'error'; Rc = '-'; DurMs = [int64]0; BytesOut = [int64]0; BytesErr = [int64]0
        WatchdogFired = $false; LaunchError = $null; JobAssigned = $false; Line = $null
        ClaimLine = $null; SidecarPath = $sidecar; SidecarWritten = $false; ForwardError = $null
        StdoutPath = $fOut; StderrPath = $fErr; ChildPid = $null; LaunchMode = $LaunchMode
    }

    $prevEnc = $null
    try { $prevEnc = [Console]::OutputEncoding } catch { }
    $job = [IntPtr]::Zero
    $jobClosed = $false
    $api = $null
    $proc = $null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        if (-not (Test-Path -LiteralPath $CollectorPath -PathType Leaf)) {
            $r.LaunchError = "collector not found: $CollectorPath"            # wrapper-detected missing collector
        } else {
            $collectorFull = (Resolve-Path -LiteralPath $CollectorPath).ProviderPath
            [System.IO.File]::WriteAllBytes($fIn, (New-Object byte[] 0))

            # ---- build the child command line (single pre-quoted string) -----------------------
            if ($ChildHost -eq 'Pwsh') {
                $hostExe = (Get-Command pwsh.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
            } else {
                $sub = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { 'Sysnative' } else { 'System32' }
                $hostExe = Join-Path $env:SystemRoot "$sub\WindowsPowerShell\v1.0\powershell.exe"   # absolute: no PATH/cwd lookup
            }
            $argv = New-Object System.Collections.ArrayList
            foreach ($a in @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-OutputFormat', 'Text', '-File')) { [void]$argv.Add($a) }
            if ($LaunchMode -eq 'Shim') {
                [System.IO.File]::WriteAllText($fShim, $script:ArShimText, (New-Object System.Text.UTF8Encoding($false)))
                [void]$argv.Add((ConvertTo-ArWinArg $fShim))
                [void]$argv.Add('-ArCollector'); [void]$argv.Add((ConvertTo-ArWinArg $collectorFull))
                if ($CollectorParameters -and $CollectorParameters.Count -gt 0) {
                    $json = $CollectorParameters | ConvertTo-Json -Depth 4 -Compress
                    [System.IO.File]::WriteAllText($fPrm, $json, (New-Object System.Text.UTF8Encoding($false)))
                    [void]$argv.Add('-ArParamsFile'); [void]$argv.Add((ConvertTo-ArWinArg $fPrm))
                }
            } else {
                [void]$argv.Add((ConvertTo-ArWinArg $collectorFull))
                foreach ($t in @($CollectorArguments)) { if ($null -ne $t) { [void]$argv.Add((ConvertTo-ArWinArg $t)) } }
            }
            $argString = ($argv -join ' ')

            $sp = @{
                FilePath = $hostExe; ArgumentList = $argString; WorkingDirectory = $RunDir
                NoNewWindow = $true; PassThru = $true                         # NO -Wait (C-03)
                RedirectStandardInput = $fIn; RedirectStandardOutput = $fOut; RedirectStandardError = $fErr
                ErrorAction = 'Stop'
            }
            $sw.Restart()
            try { $proc = Start-Process @sp }
            catch {
                # No parent console (e.g. WinRM runspace): retry once hidden instead of -NoNewWindow.
                $sp.Remove('NoNewWindow'); $sp['WindowStyle'] = 'Hidden'
                try { $proc = Start-Process @sp } catch { $r.LaunchError = $_.Exception.Message }
            }
        }

        if ($proc) {
            $r.ChildPid = $proc.Id
            $null = $proc.Handle     # cache the handle NOW: otherwise ExitCode can read $null after exit (Start-Process -PassThru)

            # ---- contain the whole tree (P-03) --------------------------------------------------
            if (-not $DisableJobObject) {
                try {
                    $api = Initialize-ArJobApi
                    $job = New-ArJob
                    if ($job -ne [IntPtr]::Zero) { $r.JobAssigned = [bool]$api::AssignProcessToJobObject($job, $proc.Handle) }
                } catch { $r.JobAssigned = $false }
            }

            # ---- the deadline (C-03): .NET WaitForExit(ms), present on 5.1 and 7 ----------------
            $watchdogFired = $false                                  # EXPLICIT state (C-02): the only source of "timeout"
            if (-not $proc.WaitForExit([int]([Math]::Min([int64][int]::MaxValue, [int64]$TimeoutSecs * 1000)))) {
                $watchdogFired = $true
                if ($r.JobAssigned) { [void]$api::TerminateJobObject($job, [uint32]1) }
                else { try { Stop-ArProcessTree -RootPid $proc.Id } catch { } }
                if (-not $proc.WaitForExit(5000)) { try { $proc.Kill() } catch { }; [void]$proc.WaitForExit(2000) }
            }
            $r.WatchdogFired = $watchdogFired

            # Reap orphans on the NORMAL path too: closing the last handle terminates every job member.
            if ($job -ne [IntPtr]::Zero -and -not $jobClosed) { [void]$api::CloseHandle($job); $jobClosed = $true }
            $sw.Stop()
            $r.DurMs = [int64]$sw.ElapsedMilliseconds

            $ec = $null
            if (-not $watchdogFired) { $raw = $proc.ExitCode; if ($null -ne $raw) { $ec = [int]$raw } }
            $st = Get-ArCollectorStatus -WatchdogFired $watchdogFired -ExitCode $ec -LaunchFailed $false
            $r.Status = $st.Status; $r.Rc = $st.Rc
        } else {
            $sw.Stop(); $r.DurMs = [int64]$sw.ElapsedMilliseconds
            $st = Get-ArCollectorStatus -WatchdogFired $false -ExitCode $null -LaunchFailed $true
            $r.Status = $st.Status; $r.Rc = $st.Rc
        }

        # ---- measure, forward, then record (record last = "written after streams drained") --------
        if ($proc) { Wait-ArFileSettle -Path @($fOut, $fErr) }
        $r.BytesOut = [int64](Get-ArFileLength $fOut)
        $r.BytesErr = [int64](Get-ArFileLength $fErr)
        $r.ClaimLine = Get-ArLastClaim $fErr
        if (-not $NoForward) {
            try { Copy-ArFileToStdStream -Path $fOut -Which out; Copy-ArFileToStdStream -Path $fErr -Which err }
            catch { $r.ForwardError = $_.Exception.Message }
        }
    } finally {
        if ($job -ne [IntPtr]::Zero -and -not $jobClosed) { try { [void]$api::CloseHandle($job) } catch { } }   # wrapper crash => children die
        if ($proc) { try { $proc.Dispose() } catch { } }
        try {
            if ($prevEnc -and ([Console]::OutputEncoding.CodePage -ne $prevEnc.CodePage)) { [Console]::OutputEncoding = $prevEnc }
        } catch { }
        if (-not $KeepIo) {
            foreach ($f in @($fOut, $fErr, $fIn, $fShim, $fPrm)) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
        }
    }

    $r.Line = Format-ArResultLine -Slug $r.Slug -Status $r.Status -Rc $r.Rc -DurMs $r.DurMs -BytesOut $r.BytesOut -BytesErr $r.BytesErr
    $r.SidecarWritten = [bool](Write-ArAppendLine -Path $sidecar -Line $r.Line)
    if ($r.ClaimLine) { [void](Write-ArAppendLine -Path (Join-Path $RunDir 'wrapper-claims.log') -Line ("collector={0} claim={1}" -f $r.Slug, $r.ClaimLine)) }
    return [pscustomobject]$r
}

function Test-ArChildUtf8 {
    <# Preflight: proves THIS host's child really emits UTF-8 (e-acute + CJK + astral) before a sweep trusts it. #>
    [CmdletBinding()]
    param([string]$RunDir = $env:ARANUM_RUN_DIR, [string]$ChildHost = 'WindowsPowerShell')
    $probe = Join-Path $RunDir 'Probe-Utf8.ps1'
    $body = '[Console]::Out.Write([string][char]0x00E9 + [string][char]0x4E2D + [char]::ConvertFromUtf32(0x1F600))'
    [System.IO.File]::WriteAllText($probe, $body, (New-Object System.Text.UTF8Encoding($false)))
    try {
        $x = Invoke-WrappedCollector -CollectorPath $probe -TimeoutSecs 30 -RunDir $RunDir -ChildHost $ChildHost -NoForward -KeepIo -SidecarName 'wrapper-probe.log'
        $got = [System.IO.File]::ReadAllBytes($x.StdoutPath)
        $want = (New-Object System.Text.UTF8Encoding($false)).GetBytes([string][char]0x00E9 + [string][char]0x4E2D + [char]::ConvertFromUtf32(0x1F600))
        return (($got.Length -eq $want.Length) -and (-not (Compare-Object $got $want)))
    } finally {
        Remove-Item -LiteralPath $probe, (Join-Path $RunDir 'wrapper-probe.log') -Force -ErrorAction SilentlyContinue
        Get-ChildItem -LiteralPath (Join-Path $RunDir 'collector-io') -Filter 'Probe-Utf8.*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}

# ---------------------------------- script entry point ---------------------------------------
# Dot-sourcing with no -CollectorPath only defines the functions above.
if ($CollectorPath) {
    try {
        $__arRes = Invoke-WrappedCollector @PSBoundParameters
    } catch {
        [Console]::Error.WriteLine('aranum-wrapper: refused: ' + $_.Exception.Message)
        exit 3
    }
    if (-not $__arRes.SidecarWritten) { exit 5 }
    if ($__arRes.ForwardError)        { exit 4 }
    exit 0
}
