#Requires -Version 5.1
<#
.SYNOPSIS
    Run ONE Windows host-enum collector and record its execution-result envelope (ADR-008 s2.6, Windows).

.DESCRIPTION
    Contract: docs/adr/ADR-008 + ADDENDUM-01/02/03. Record grammar = ADDENDUM-02 s3.1; Windows evidence
    topology = ADDENDUM-02 s3.2 + ADDENDUM-03 s3.1 (per-host sidecar, one wrapper per host-slug at a time);
    env scrub = ADDENDUM-02 s3.3; launch plumbing = ADDENDUM-02 s3.9-3/4; host grammar and slug =
    ADDENDUM-03 s3.5 / s3.3.

    Files (all under  <RunDir>\<host-slug>\ ):
      wrapper-results.log  control-record sidecar. ONLY [COLLECTOR-BEGIN], `child-suspended inv=<uuid>`
                           and [RESULT] lines (UTF-8, no BOM, LF). Opened ONCE for the wrapper's lifetime
                           (FileMode.Append, FileAccess.Write, FileShare.Read) and held by one StreamWriter
                           (AutoFlush); records are never written by re-opening the path.
      winenum.txt          findings stream: a `--- collector=<slug> inv=<uuid> ---` boundary line (short-lived
                           AppendAllText, before the child exists) followed by the collector's STDOUT bytes,
                           verbatim, through a second long-lived FileStream. Never shared between wrappers.
    The collector's STDERR is counted (bytes_err) and forwarded byte-for-byte to this process's own stderr
    (the driver captures it as winenum.err). It is not written into either evidence file.

    Launch (-LaunchBackend Win32, the default on Windows): CreateProcessW with
    CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_BREAKAWAY_FROM_JOB, an explicit UTF-16 environment
    block, anonymous pipes for stdin/stdout/stderr (the child ends made inheritable with SetHandleInformation),
    then  AssignProcessToJobObject -> `child-suspended` diagnostic -> ResumeThread -> bounded
    WaitForSingleObject slices while the pipes are drained. The child never runs an instruction outside the
    Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE), so no descendant can escape it. The Win32 declarations
    are emitted in memory with Reflection.Emit: Add-Type on 5.1 compiles through csc.exe into %TEMP%.
    -LaunchBackend Portable (default off Windows, and what the cross-platform unit tests use) starts the
    child with System.Diagnostics.Process: no suspended start and no Job Object, so it carries none of the
    containment guarantees above.

    STATUS OF THIS FILE: the pure logic (grammar, slug, env block, classification, quoting, struct layout)
    and the Portable backend are exercised by aranumtoolkit/tests/test_invoke_wrapped_collector.ps1 on pwsh.
    The Win32 launch path itself has NOT been executed on a Windows host from this repository's CI-less
    development environment; run that harness on Windows PowerShell 5.1 and pwsh 7 before relying on it.

.PARAMETER CollectorPath   Absolute or relative path to the collector .ps1.
.PARAMETER TimeoutSecs     Per-collector deadline (default 60). The deadline firing is the ONLY source of status=timeout.
.PARAMETER Slug            Optional. Must equal the registry slug for the basename (case-insensitive).
.PARAMETER TargetHost      The host the collector runs against (alias -Host). Raw host string; one of the four
                           ADDENDUM-03 s3.5 productions. Falls back to $env:ARANUM_WRAPPER_HOST; the parameter wins.
                           (Named TargetHost because $Host is a PowerShell automatic variable.)
.PARAMETER InvocationId    UUID minted by the driver (default $env:ARANUM_INVOCATION_ID); echoed as inv= in every record.
.PARAMETER CollectorParameters Named parameters for the collector (Shim mode only; passed via a JSON file).
.PARAMETER CollectorArguments  Raw argument tokens (Direct mode only).
.PARAMETER LaunchMode      Shim (default; forces UTF-8 in the child) | Direct (literal -File <collector>).
.PARAMETER ChildHost       WindowsPowerShell (default, powershell.exe 5.1) | Pwsh. Off Windows the child is always pwsh.
.PARAMETER RunDir          Defaults to $env:ARANUM_RUN_DIR. Must exist. Never falls back to $env:TEMP.
.PARAMETER LaunchBackend   Auto (default) | Win32 | Portable.
.PARAMETER NoForward       Do not copy collector stderr to this process's stderr (it is still counted).
.PARAMETER KeepIo          Keep the per-invocation shim/params files (debugging / tests only).
.PARAMETER DisableJobObject Test hook: no Job Object; timeout falls back to the CIM process-tree kill.
.PARAMETER OnChildSuspended Test hook: scriptblock invoked with the child pid after the `child-suspended`
                           diagnostic is written and before ResumeThread (Win32 backend only).

    Wrapper exit codes when run as a script (ADR-008 s2.6):
      0 record durably written, output forwarded
      3 refused before launch (bad RunDir / host / invocation id / slug / backend); NO record written
      4 record written but a forwarding / findings-stream write failed, or the output drain was cut short
      5 record could NOT be written (the collector is not launched; driver treats it as "wrapper bypass")
#>
[CmdletBinding()]
param(
    [string]$CollectorPath,
    [ValidateRange(1, 86400)][int]$TimeoutSecs = 60,
    [string]$Slug,
    [Alias('Host')][string]$TargetHost,
    [string]$InvocationId = $env:ARANUM_INVOCATION_ID,
    [hashtable]$CollectorParameters,
    [string[]]$CollectorArguments,
    [ValidateSet('Shim', 'Direct')][string]$LaunchMode = 'Shim',
    [ValidateSet('WindowsPowerShell', 'Pwsh')][string]$ChildHost = 'WindowsPowerShell',
    [string]$RunDir = $env:ARANUM_RUN_DIR,
    [ValidateSet('Auto', 'Win32', 'Portable')][string]$LaunchBackend = 'Auto',
    [switch]$NoForward,
    [switch]$KeepIo,
    [switch]$DisableJobObject,
    [scriptblock]$OnChildSuspended
)

$script:ArUtf8 = New-Object System.Text.UTF8Encoding($false)

# Wrapper control-plane variables: scrubbed from the child (ADDENDUM-02 s3.3). A future one is added by name.
$script:ArControlPlaneVars = @('ARANUM_INVOCATION_ID', 'ARANUM_RESULT_FD', 'ARANUM_DIAG_FD', 'ARANUM_RUN_DIR', 'ARANUM_WRAPPER_HOST')

# Explicit Windows basename -> slug table (18 entries). The slug IS the preserved-case basename sans ".ps1".
# Lookup is case-insensitive (PowerShell hashtables are); the VALUE is the canonical emitted slug.
$script:ArSlugTable = @{
    'Get-ADCSMisconfig.ps1'         = 'Get-ADCSMisconfig'
    'Get-AlwaysInstallElevated.ps1' = 'Get-AlwaysInstallElevated'
    'Get-DPAPIBlobs.ps1'            = 'Get-DPAPIBlobs'
    'Get-GPPCPassword.ps1'          = 'Get-GPPCPassword'
    'Get-LAPSPassword.ps1'          = 'Get-LAPSPassword'
    'Get-NamedPipes.ps1'            = 'Get-NamedPipes'
    'Get-PetitPotamSignals.ps1'     = 'Get-PetitPotamSignals'
    'Get-PrintNightmare.ps1'        = 'Get-PrintNightmare'
    'Get-ScheduledTasks.ps1'        = 'Get-ScheduledTasks'
    'Get-ServiceMisconfig.ps1'      = 'Get-ServiceMisconfig'
    'Get-StoredCreds.ps1'           = 'Get-StoredCreds'
    'Get-ThickClientEnum.ps1'       = 'Get-ThickClientEnum'
    'Get-TokenPrivileges.ps1'       = 'Get-TokenPrivileges'
    'Get-UnquotedServices.ps1'      = 'Get-UnquotedServices'
    'Get-WritablePathDirs.ps1'      = 'Get-WritablePathDirs'
    'Invoke-HostPosture.ps1'        = 'Invoke-HostPosture'
    'Invoke-PrivEscEnum.ps1'        = 'Invoke-PrivEscEnum'
    'Test-CoercedAuth.ps1'          = 'Test-CoercedAuth'
}
# ADDENDUM-02 s3.1:  slug = ALPHA *( ALPHA / DIGIT / "-" / "_" ).  \z (not $) so a trailing LF cannot slip in.
$script:ArSlugRegex = '^[A-Za-z][A-Za-z0-9_-]*\z'
$script:ArUuidRegex = '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\z'

# Embedded shim: runs INSIDE the child and must reproduce the exit code `-File <collector>` would give:
# an explicit `exit N` -> N, normal completion -> 0, a script-terminating error -> 1. Dot-sourcing the collector
# does NOT do that (an `exit` inside a dot-sourced file ends only that file; the shim would carry on and
# report 0), so the collector is invoked with `&` and its outcome is read back: `$?` is $false after the call
# only for an explicit non-zero exit (or an error), and then $LASTEXITCODE holds N. A stale non-zero
# $LASTEXITCODE left by a native command in a collector that finished normally (`$?` $true) is ignored.
# Measured on pwsh 7 against `pwsh -File` for nine collector shapes; Windows PowerShell 5.1 not measured here.
# ASCII only (5.1 reads BOM-less files as ANSI).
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
$global:LASTEXITCODE = $null
& $ArCollector @ArSplat
$ArOk = $?
$ArRc = $global:LASTEXITCODE
if (-not $ArOk) {
    if ($null -ne $ArRc -and $ArRc -ne 0) { exit $ArRc }
    exit 1
}
exit 0
'@

# --------------------------------------- pure helpers ----------------------------------------

function Get-ArCollectorSlug {
    <# Canonical slug for a collector path, or $null if the basename/override is unusable. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path, [string]$SlugOverride)
    $file = [System.IO.Path]::GetFileName($Path)
    if ($script:ArSlugTable.ContainsKey($file)) {
        $slug = [string]$script:ArSlugTable[$file]                          # canonical case from the table
    } else {
        $slug = [System.IO.Path]::GetFileNameWithoutExtension($file)       # unregistered: preserved basename
    }
    if ($SlugOverride -and ($SlugOverride -ine $slug)) { return $null }     # an override may only restate it
    if (-not [regex]::IsMatch($slug, $script:ArSlugRegex)) { return $null }
    return $slug
}

function Get-ArHostKind {
    <# ADDENDUM-03 s3.5: ipv4 | ipv6 | domain | encoded, or $null when the host matches no production.
       The ipv6 production is bracketed colon-separated hex groups with an optional %zone and cannot express
       "::" compression; a compressed address is passed percent-encoded (the encoded-host production). #>
    [CmdletBinding()]
    param([AllowEmptyString()][string]$HostString)
    if ([string]::IsNullOrEmpty($HostString)) { return $null }
    if ([regex]::IsMatch($HostString, '^[0-9]{1,3}(\.[0-9]{1,3}){3}\z')) { return 'ipv4' }
    if ([regex]::IsMatch($HostString, '^\[[0-9A-Fa-f]+(:[0-9A-Fa-f]+)*(%[A-Za-z0-9]+)?\]\z')) { return 'ipv6' }
    if ([regex]::IsMatch($HostString, '^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\z')) { return 'domain' }
    if ([regex]::IsMatch($HostString, '^([A-Za-z0-9_.-]|%[0-9A-Fa-f]{2})+\z')) { return 'encoded' }
    return $null
}

function ConvertTo-ArHostSlug {
    <# ADDENDUM-03 s3.3 make_host_slug v2 for an ASCII host: urllib.parse.quote(host, safe='').casefold(), then
       reject reserved Windows device stems (before the first dot), '.', '..', '', leading/trailing '.', and
       NUL / '/' / '\' / ':'. Percent-escapes in an already-encoded host are decoded first (-Decode) so the slug
       equals the driver's slug of the raw host. Returns the slug; throws ArHostSlugInvalid otherwise. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$HostString, [switch]$Decode)
    $sb = New-Object System.Text.StringBuilder
    $i = 0
    $n = $HostString.Length
    while ($i -lt $n) {
        $c = [int][char]$HostString[$i]
        if ($Decode -and $c -eq 37 -and ($i + 2) -lt $n + 0 -and [regex]::IsMatch($HostString.Substring($i + 1, 2), '^[0-9A-Fa-f]{2}\z')) {
            $c = [Convert]::ToInt32($HostString.Substring($i + 1, 2), 16); $i += 3
        } else { $i += 1 }
        if ($c -ge 65 -and $c -le 90) { $c += 32 }                           # casefold A-Z
        if (($c -ge 97 -and $c -le 122) -or ($c -ge 48 -and $c -le 57) -or $c -eq 45 -or $c -eq 46 -or $c -eq 95 -or $c -eq 126) {
            [void]$sb.Append([char]$c)                                       # unreserved: kept as-is
        } else {
            [void]$sb.Append('%').Append(([int]$c).ToString('x2'))           # %hh, lowercase
        }
    }
    $slug = $sb.ToString()
    $stem = $slug.Split('.')[0]
    if ($stem -in @('con', 'nul', 'aux', 'prn', 'com1', 'com2', 'com3', 'com4', 'com5', 'com6', 'com7', 'com8', 'com9',
                    'lpt1', 'lpt2', 'lpt3', 'lpt4', 'lpt5', 'lpt6', 'lpt7', 'lpt8', 'lpt9')) {
        throw (New-Object System.ArgumentException("ArHostSlugInvalid: reserved Windows device basename: $stem"))
    }
    if ($slug -in @('', '.', '..') -or $slug.StartsWith('.') -or $slug.EndsWith('.')) {
        throw (New-Object System.ArgumentException('ArHostSlugInvalid: degenerate slug'))
    }
    if ($slug.IndexOfAny([char[]]@([char]0, '/', '\', ':')) -ge 0) {
        throw (New-Object System.ArgumentException('ArHostSlugInvalid: invalid filesystem char in slug'))
    }
    return $slug
}

function ConvertTo-ArWinArg {
    <# CommandLineToArgvW-compatible quoting of ONE argument. #>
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
    <# The ONLY place status is decided. WatchdogFired is the sole source of "timeout" (C-02); rc is "-" on
       timeout and on launch failure; an exit code is reported unsigned (GetExitCodeProcess is a DWORD). #>
    [CmdletBinding()]
    param([bool]$WatchdogFired, $ExitCode, [bool]$LaunchFailed)
    if ($LaunchFailed)  { return @{ Status = 'error'; Rc = '-' } }
    if ($WatchdogFired) { return @{ Status = 'timeout'; Rc = '-' } }
    if ($null -eq $ExitCode) { return @{ Status = 'error'; Rc = '-' } }      # never [int]$null -> 0
    if ($ExitCode -is [uint32]) { $u = [uint32]$ExitCode }
    else { $u = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$ExitCode), 0) }
    $rc = $u.ToString([System.Globalization.CultureInfo]::InvariantCulture)
    if ($u -eq 0)  { return @{ Status = 'completed'; Rc = $rc } }
    if ($u -eq 77) { return @{ Status = 'skipped_not_applicable'; Rc = $rc } }
    return @{ Status = 'error'; Rc = $rc }
}

function Format-ArBeginLine {
    <# [COLLECTOR-BEGIN] per ADDENDUM-02 s3.1: strict field order, one SP, second-resolution UTC Zulu ts. #>
    param([string]$Slug, [string]$Inv, [string]$HostString, [datetime]$Utc = [DateTime]::UtcNow)
    $ic = [System.Globalization.CultureInfo]::InvariantCulture
    $ts = $Utc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $ic)
    return [string]::Format($ic, '[COLLECTOR-BEGIN] collector={0} inv={1} host={2} ts={3}', $Slug, $Inv, $HostString, $ts)
}

function Format-ArResultLine {
    <# [RESULT] per ADDENDUM-02 s3.1. watchdog_fired=true is emitted ONLY when status=timeout (required there,
       optional-and-false elsewhere: omitted). #>
    param([string]$Slug, [string]$Status, [string]$Rc, [int64]$DurMs, [int64]$BytesOut, [int64]$BytesErr, [string]$Inv)
    $ic = [System.Globalization.CultureInfo]::InvariantCulture
    $line = [string]::Format($ic, '[RESULT] collector={0} status={1} rc={2} dur_ms={3} bytes_out={4} bytes_err={5} inv={6} record_version=1',
        $Slug, $Status, $Rc, $DurMs, $BytesOut, $BytesErr, $Inv)
    if ($Status -eq 'timeout') { $line += ' watchdog_fired=true' }
    return $line
}

function New-ArChildEnvironment {
    <# The child's environment: the parent's, minus the five control-plane variables. Every other variable
       (including the ARANUM_IMDS_PROBE / ARANUM_ALLOW_DOMAIN_READS / ARANUM_WRITE_ENABLED gates) is preserved.
       Keys are matched case-insensitively (Windows names are). Returns a case-insensitive sorted dictionary. #>
    [CmdletBinding()]
    param([System.Collections.IDictionary]$Source = ([System.Environment]::GetEnvironmentVariables()))
    $out = New-Object 'System.Collections.Generic.SortedDictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($k in @($Source.Keys)) {
        $name = [string]$k
        if ([string]::IsNullOrEmpty($name) -or $name.IndexOf([char]0) -ge 0) { continue }
        if ($script:ArControlPlaneVars -contains $name) { continue }         # -contains is case-insensitive
        $out[$name] = [string]$Source[$k]
    }
    return $out
}

function ConvertTo-ArEnvBlock {
    <# CREATE_UNICODE_ENVIRONMENT block: name=value NUL ... NUL NUL, sorted case-insensitively (already is). #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][System.Collections.IDictionary]$Environment)
    $sb = New-Object System.Text.StringBuilder
    foreach ($kv in $Environment.GetEnumerator()) {
        [void]$sb.Append([string]$kv.Key).Append('=').Append([string]$kv.Value).Append([char]0)
    }
    if ($Environment.Count -eq 0) { [void]$sb.Append([char]0) }              # an empty block is two NULs
    [void]$sb.Append([char]0)
    return ,$sb.ToString().ToCharArray()                                     # unary comma: do not unroll into object[]
}

function Write-ArDiag {
    <# Wrapper diagnostics go to this process's stderr, never into an evidence file. #>
    param([string]$Level, [string]$Code, [string]$Detail, [string]$Slug, [string]$Inv)
    try {
        $d = ($Detail -replace '[^A-Za-z0-9._:,\\/ -]', '_')
        if ($d.Length -gt 200) { $d = $d.Substring(0, 200) }
        [Console]::Error.WriteLine("[WRAPPER-$Level] collector=$Slug inv=$Inv code=$Code detail=$d")
    } catch { }
}

function Stop-ArWith {
    <# Terminating error carrying the exit-code class: ArRefused (3) or ArRecordFailed (5). #>
    param([ValidateSet('ArRefused', 'ArRecordFailed')][string]$Id, [string]$Message)
    $ex = New-Object System.InvalidOperationException($Message)
    $er = New-Object System.Management.Automation.ErrorRecord($ex, $Id, [System.Management.Automation.ErrorCategory]::InvalidOperation, $null)
    throw $er
}

function Test-ArEndsWithoutLf {
    <# True when the file exists, is non-empty and its last byte is not LF (so the next line would glue on). #>
    param([string]$Path)
    if (-not [System.IO.File]::Exists($Path)) { return $false }
    $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        if ($fs.Length -eq 0) { return $false }
        [void]$fs.Seek(-1, [System.IO.SeekOrigin]::End)
        return ($fs.ReadByte() -ne 10)
    } finally { $fs.Dispose() }
}

# ------------------------------------ Win32 (Reflection.Emit) ---------------------------------

function Initialize-ArWin32Api {
    <# In-memory P/Invoke + struct emission (no csc.exe, nothing written to %TEMP%). Static
       AssemblyBuilder.DefineDynamicAssembly exists on .NET Framework 4.5-4.8 and .NET Core/5+.
       Declarations only: nothing here calls into kernel32, so this also runs (for tests) off Windows. #>
    [CmdletBinding()]
    param()
    if ($script:ArWin32) { return $script:ArWin32 }
    $an  = New-Object System.Reflection.AssemblyName 'AranumWin32'
    $asm = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($an, [System.Reflection.Emit.AssemblyBuilderAccess]::Run)
    $mod = $asm.DefineDynamicModule('AranumWin32')

    $structAttr = [System.Reflection.TypeAttributes]'Public, Sealed, SequentialLayout, BeforeFieldInit'
    $mkStruct = {
        param([string]$Name, [object[]]$Fields)
        $sb = $mod.DefineType($Name, $structAttr, [System.ValueType])
        foreach ($f in $Fields) { [void]$sb.DefineField($f[0], $f[1], [System.Reflection.FieldAttributes]::Public) }
        return $sb.CreateType()
    }
    $ptr = [IntPtr]; $u32 = [uint32]; $u16 = [uint16]
    $siType = & $mkStruct 'Aranum.STARTUPINFOW' @(
        , @('cb', $u32) + @(
        @('lpReserved', $ptr), @('lpDesktop', $ptr), @('lpTitle', $ptr),
        @('dwX', $u32), @('dwY', $u32), @('dwXSize', $u32), @('dwYSize', $u32),
        @('dwXCountChars', $u32), @('dwYCountChars', $u32), @('dwFillAttribute', $u32), @('dwFlags', $u32),
        @('wShowWindow', $u16), @('cbReserved2', $u16), @('lpReserved2', $ptr),
        @('hStdInput', $ptr), @('hStdOutput', $ptr), @('hStdError', $ptr)))
    $piType = & $mkStruct 'Aranum.PROCESS_INFORMATION' @(
        @('hProcess', $ptr), @('hThread', $ptr), @('dwProcessId', $u32), @('dwThreadId', $u32))

    $tb = $mod.DefineType('Aranum.Kernel32', 'Public,Abstract,Sealed')
    $dllImport = [System.Runtime.InteropServices.DllImportAttribute]
    $dllCtor   = $dllImport.GetConstructor([Type[]]@([string]))
    $setLast   = $dllImport.GetField('SetLastError')
    $sbType    = [System.Text.StringBuilder]
    $defs = @(
        @('CreateJobObjectW',         $ptr,  [Type[]]@($ptr, [string])),
        @('SetInformationJobObject',  [bool], [Type[]]@($ptr, [int], $ptr, $u32)),
        @('AssignProcessToJobObject', [bool], [Type[]]@($ptr, $ptr)),
        @('TerminateJobObject',       [bool], [Type[]]@($ptr, $u32)),
        @('TerminateProcess',         [bool], [Type[]]@($ptr, $u32)),
        @('CloseHandle',              [bool], [Type[]]@($ptr)),
        @('CreatePipe',               [bool], [Type[]]@($ptr.MakeByRefType(), $ptr.MakeByRefType(), $ptr, $u32)),
        @('SetHandleInformation',     [bool], [Type[]]@($ptr, $u32, $u32)),
        @('ResumeThread',             $u32,  [Type[]]@($ptr)),
        @('WaitForSingleObject',      $u32,  [Type[]]@($ptr, $u32)),
        @('GetExitCodeProcess',       [bool], [Type[]]@($ptr, $u32.MakeByRefType())),
        @('CreateProcessW',           [bool], [Type[]]@([string], $sbType, $ptr, $ptr, [bool], $u32, $ptr, [string],
                                                         $siType.MakeByRefType(), $piType.MakeByRefType()))
    )
    foreach ($d in $defs) {
        $mb = $tb.DefinePInvokeMethod($d[0], 'kernel32.dll', 'Public,Static,PinvokeImpl',
            [System.Reflection.CallingConventions]::Standard, $d[1], $d[2],
            [System.Runtime.InteropServices.CallingConvention]::Winapi, [System.Runtime.InteropServices.CharSet]::Unicode)
        $mb.SetImplementationFlags([System.Reflection.MethodImplAttributes]::PreserveSig)   # return BOOL, not HRESULT-throw
        $cab = New-Object System.Reflection.Emit.CustomAttributeBuilder($dllCtor, [object[]]@('kernel32.dll'),
            [System.Reflection.FieldInfo[]]@($setLast), [object[]]@($true))
        $mb.SetCustomAttribute($cab)                                                       # Marshal.GetLastWin32Error() valid
    }
    $script:ArWin32 = [pscustomobject]@{ Api = $tb.CreateType(); StartupInfo = $siType; ProcessInformation = $piType }
    return $script:ArWin32
}

function New-ArJob {
    <# Unnamed job with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000). Returns the handle or [IntPtr]::Zero. #>
    $api = (Initialize-ArWin32Api).Api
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
    <# Fallback when no Job Object is in play. Snapshot the parent->child map once, kill leaves first.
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

function Start-ArWin32Child {
    <# CreateProcessW(CREATE_SUSPENDED) -> AssignProcessToJobObject -> child-suspended diagnostic -> ResumeThread.
       Returns a handle object (Pid, OutStream, ErrStream, JobAssigned, LaunchError and the Wait/Kill/Reap/
       GetExitCode/Dispose script blocks) or an object with LaunchError set and no process. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string]$CommandLine,
        [Parameter(Mandatory = $true)][char[]]$EnvBlock,
        [string]$WorkingDirectory,
        [bool]$UseJob = $true,
        [scriptblock]$OnSuspended
    )
    $w32 = Initialize-ArWin32Api
    $api = $w32.Api
    $marshal = [System.Runtime.InteropServices.Marshal]
    $fail = { param($m) return [pscustomobject]@{ LaunchError = $m; Pid = $null } }
    $INHERIT = [uint32]1
    $job = [IntPtr]::Zero
    if ($UseJob) { try { $job = New-ArJob } catch { $job = [IntPtr]::Zero } }
    $inR = [IntPtr]::Zero;  $inW = [IntPtr]::Zero
    $outR = [IntPtr]::Zero; $outW = [IntPtr]::Zero
    $errR = [IntPtr]::Zero; $errW = [IntPtr]::Zero
    $hProc = [IntPtr]::Zero; $hThread = [IntPtr]::Zero; $envPtr = [IntPtr]::Zero
    $handedOff = $false
    try {
        if (-not $api::CreatePipe([ref]$inR, [ref]$inW, [IntPtr]::Zero, [uint32]0))   { return (& $fail 'CreatePipe(stdin) failed') }
        if (-not $api::CreatePipe([ref]$outR, [ref]$outW, [IntPtr]::Zero, [uint32]0)) { return (& $fail 'CreatePipe(stdout) failed') }
        if (-not $api::CreatePipe([ref]$errR, [ref]$errW, [IntPtr]::Zero, [uint32]0)) { return (& $fail 'CreatePipe(stderr) failed') }
        # Only the child's ends are inheritable (created non-inheritable; SetHandleInformation turns it on).
        foreach ($h in @($inR, $outW, $errW)) {
            if (-not $api::SetHandleInformation($h, $INHERIT, $INHERIT)) { return (& $fail 'SetHandleInformation failed') }
        }
        # stdin = an already-closed pipe: the child reads EOF immediately and never sees the operator's console.
        [void]$api::CloseHandle($inW); $inW = [IntPtr]::Zero

        $si = [Activator]::CreateInstance($w32.StartupInfo)
        $siT = $w32.StartupInfo
        $siT.GetField('cb').SetValue($si, [uint32]$marshal::SizeOf($si))     # the object overload: Type overload is ambiguous in PS
        $siT.GetField('dwFlags').SetValue($si, [uint32]0x100)                # STARTF_USESTDHANDLES
        $siT.GetField('hStdInput').SetValue($si, $inR)
        $siT.GetField('hStdOutput').SetValue($si, $outW)
        $siT.GetField('hStdError').SetValue($si, $errW)
        $pi = [Activator]::CreateInstance($w32.ProcessInformation)

        $envPtr = $marshal::AllocHGlobal(2 * $EnvBlock.Length)
        $marshal::Copy($EnvBlock, 0, $envPtr, $EnvBlock.Length)

        $CREATE_SUSPENDED = [uint32]0x4; $CREATE_UNICODE_ENVIRONMENT = [uint32]0x400; $CREATE_BREAKAWAY_FROM_JOB = [uint32]0x01000000
        $flags = $CREATE_SUSPENDED -bor $CREATE_UNICODE_ENVIRONMENT -bor $CREATE_BREAKAWAY_FROM_JOB
        $create = $api.GetMethod('CreateProcessW')
        $wd = if ($WorkingDirectory) { $WorkingDirectory } else { $null }
        $ok = $false
        $err = 0
        $breakaway = $true
        for ($attempt = 0; $attempt -lt 2 -and -not $ok; $attempt++) {
            $cmd = New-Object System.Text.StringBuilder($CommandLine, [Math]::Max(32768, $CommandLine.Length + 1))
            $argv = [object[]]@($ExePath, $cmd, [IntPtr]::Zero, [IntPtr]::Zero, $true, [uint32]$flags, $envPtr, $wd, $si, $pi)
            $ok = [bool]$create.Invoke($null, $argv)
            $err = $marshal::GetLastWin32Error()
            if ($ok) { $pi = $argv[9]; break }
            # The wrapper itself may run inside a job that does not permit breakaway (ERROR_ACCESS_DENIED = 5).
            # A suspended child is still assigned to OUR job below (nested jobs, Windows 8+), so retry without it.
            if ($attempt -eq 0 -and $err -eq 5) { $flags = [uint32]($flags - $CREATE_BREAKAWAY_FROM_JOB); $breakaway = $false; continue }
            break
        }
        if (-not $ok) { return (& $fail ("CreateProcessW failed, win32 error {0}" -f $err)) }
        $hProc = [IntPtr]$w32.ProcessInformation.GetField('hProcess').GetValue($pi)
        $hThread = [IntPtr]$w32.ProcessInformation.GetField('hThread').GetValue($pi)
        $childPid = [int][uint32]$w32.ProcessInformation.GetField('dwProcessId').GetValue($pi)

        # The parent no longer needs the child's ends; closing them is what lets the pipes reach EOF.
        foreach ($h in @($inR, $outW, $errW)) { [void]$api::CloseHandle($h) }
        $inR = [IntPtr]::Zero; $outW = [IntPtr]::Zero; $errW = [IntPtr]::Zero

        $jobAssigned = $false
        if ($job -ne [IntPtr]::Zero) { $jobAssigned = [bool]$api::AssignProcessToJobObject($job, $hProc) }
        if ($UseJob -and -not $jobAssigned) {
            # Never let an uncontained collector run when containment was requested.
            [void]$api::TerminateProcess($hProc, [uint32]1)
            return (& $fail 'AssignProcessToJobObject failed; collector not resumed')
        }
        if ($OnSuspended) { & $OnSuspended $childPid }                       # writes `child-suspended inv=<uuid>`; test hook
        $resumed = $api::ResumeThread($hThread)
        if ($resumed -eq [uint32]::MaxValue) {
            [void]$api::TerminateProcess($hProc, [uint32]1)
            return (& $fail 'ResumeThread failed')
        }

        $outStream = New-Object System.IO.FileStream((New-Object Microsoft.Win32.SafeHandles.SafeFileHandle($outR, $true)), [System.IO.FileAccess]::Read, 1, $false)
        $outR = [IntPtr]::Zero
        $errStream = New-Object System.IO.FileStream((New-Object Microsoft.Win32.SafeHandles.SafeFileHandle($errR, $true)), [System.IO.FileAccess]::Read, 1, $false)
        $errR = [IntPtr]::Zero

        $state = @{ Job = $job; Proc = $hProc; Thread = $hThread; JobAssigned = $jobAssigned; Pid = $childPid }
        $handedOff = $true
        return [pscustomobject]@{
            LaunchError = $null
            Pid         = $childPid
            OutStream   = $outStream
            ErrStream   = $errStream
            JobAssigned = $jobAssigned
            Breakaway   = $breakaway
            # WaitForSingleObject(hProcess, ms): signalled (0) or failed ($FFFFFFFF) both mean "stop waiting".
            Wait        = { param([uint32]$ms) $r = $api::WaitForSingleObject($state.Proc, $ms); return ($r -eq [uint32]0 -or $r -eq [uint32]::MaxValue) }.GetNewClosure()
            Kill        = {
                if ($state.Job -ne [IntPtr]::Zero) { [void]$api::TerminateJobObject($state.Job, [uint32]1) }
                else { try { Stop-ArProcessTree -RootPid $state.Pid } catch { }; [void]$api::TerminateProcess($state.Proc, [uint32]1) }
            }.GetNewClosure()
            # After the main process is gone: closing the last job handle kills every straggler (KILL_ON_JOB_CLOSE).
            Reap        = { if ($state.Job -ne [IntPtr]::Zero) { [void]$api::CloseHandle($state.Job); $state.Job = [IntPtr]::Zero } }.GetNewClosure()
            GetExitCode = { $c = [uint32]0; if ($api::GetExitCodeProcess($state.Proc, [ref]$c)) { return $c } else { return $null } }.GetNewClosure()
            Dispose     = {
                foreach ($k in @('Job', 'Thread', 'Proc')) { if ($state[$k] -ne [IntPtr]::Zero) { [void]$api::CloseHandle($state[$k]); $state[$k] = [IntPtr]::Zero } }
            }.GetNewClosure()
        }
    } finally {
        foreach ($h in @($inR, $inW, $outR, $outW, $errR, $errW)) { if ($h -ne [IntPtr]::Zero) { [void]$api::CloseHandle($h) } }
        if ($envPtr -ne [IntPtr]::Zero) { $marshal::FreeHGlobal($envPtr) }
        if (-not $handedOff) {
            foreach ($h in @($hThread, $hProc, $job)) { if ($h -ne [IntPtr]::Zero) { [void]$api::CloseHandle($h) } }
        }
    }
}

function Start-ArPortableChild {
    <# System.Diagnostics.Process launch (no suspended start, no Job Object). Cross-platform: this is what the
       unit tests drive off Windows. Same handle-object shape as Start-ArWin32Child. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string]$ArgumentString,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Environment,
        [string]$WorkingDirectory,
        [scriptblock]$OnSuspended
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.Arguments = $ArgumentString
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    $psi.EnvironmentVariables.Clear()
    foreach ($kv in $Environment.GetEnumerator()) { $psi.EnvironmentVariables[[string]$kv.Key] = [string]$kv.Value }
    try { $proc = [System.Diagnostics.Process]::Start($psi) }
    catch { return [pscustomobject]@{ LaunchError = $_.Exception.Message; Pid = $null } }
    try { $proc.StandardInput.Close() } catch { }                           # EOF on stdin, never the operator's console
    $null = $proc.Handle                                                    # cache now: ExitCode can otherwise read $null after exit
    $state = @{ Proc = $proc }
    return [pscustomobject]@{
        LaunchError = $null
        Pid         = $proc.Id
        OutStream   = $proc.StandardOutput.BaseStream
        ErrStream   = $proc.StandardError.BaseStream
        JobAssigned = $false
        Breakaway   = $false
        Wait        = { param([uint32]$ms) return [bool]$state.Proc.WaitForExit([int]$ms) }.GetNewClosure()
        Kill        = { try { $state.Proc.Kill($true) } catch { try { $state.Proc.Kill() } catch { } } }.GetNewClosure()
        Reap        = { }
        GetExitCode = { try { return [int]$state.Proc.ExitCode } catch { return $null } }.GetNewClosure()
        Dispose     = { try { $state.Proc.Dispose() } catch { } }.GetNewClosure()
    }
}

# --------------------------------------- output pump ----------------------------------------

function Invoke-ArPump {
    <# Drain the child's stdout/stderr pipes from ONE thread while polling for exit and the deadline, so the
       counts are exact by construction (every byte read is counted, then written). stdout -> OutDst (the
       findings FileStream; $null discards), stderr -> ErrDst ($null discards). The deadline is measured on
       $Clock; exit/deadline polling is bounded WaitForSingleObject slices via -WaitSlice. After exit,
       -OnExited reaps stragglers (closes the job) and the drain is bounded by -DrainBoundMs. #>
    [CmdletBinding()]
    param(
        [System.IO.Stream]$OutSrc, [System.IO.Stream]$ErrSrc,
        [System.IO.Stream]$OutDst, [System.IO.Stream]$ErrDst,
        [Parameter(Mandatory = $true)][scriptblock]$WaitSlice,
        [scriptblock]$OnExited, [scriptblock]$OnDeadline,
        [Parameter(Mandatory = $true)][System.Diagnostics.Stopwatch]$Clock,
        [int64]$DeadlineMs = 60000,
        [int]$DrainBoundMs = 10000,
        [int]$KillBoundMs = 7000
    )
    $res = [ordered]@{
        BytesOut = [int64]0; BytesErr = [int64]0; DeadlineFired = $false; Exited = $false; ExitedAtMs = [int64]-1
        DrainTimedOut = $false; Stuck = $false; WriteError = $null; OutPending = $false; ErrPending = $false
    }
    $bufO = New-Object byte[] 65536
    $bufE = New-Object byte[] 65536
    $tO = $null; $tE = $null
    $eofO = ($null -eq $OutSrc); $eofE = ($null -eq $ErrSrc)
    $firedAt = [int64]-1
    while ($true) {
        $progress = $false
        if (-not $eofO) {
            if ($null -eq $tO) { $tO = $OutSrc.ReadAsync($bufO, 0, $bufO.Length) }
            if ($tO.IsCompleted) {
                $n = 0
                if (-not $tO.IsFaulted -and -not $tO.IsCanceled) { $n = [int]$tO.Result }
                $tO = $null
                if ($n -le 0) { $eofO = $true }
                else {
                    $res.BytesOut += $n; $progress = $true
                    if ($OutDst -and -not $res.WriteError) {
                        try { $OutDst.Write($bufO, 0, $n); $OutDst.Flush() } catch { $res.WriteError = $_.Exception.Message }
                    }
                }
            }
        }
        if (-not $eofE) {
            if ($null -eq $tE) { $tE = $ErrSrc.ReadAsync($bufE, 0, $bufE.Length) }
            if ($tE.IsCompleted) {
                $n = 0
                if (-not $tE.IsFaulted -and -not $tE.IsCanceled) { $n = [int]$tE.Result }
                $tE = $null
                if ($n -le 0) { $eofE = $true }
                else {
                    $res.BytesErr += $n; $progress = $true
                    if ($ErrDst -and -not $res.WriteError) {
                        try { $ErrDst.Write($bufE, 0, $n); $ErrDst.Flush() } catch { $res.WriteError = $_.Exception.Message }
                    }
                }
            }
        }
        if ($res.Exited) {
            if ($eofO -and $eofE) { break }
            if (($Clock.ElapsedMilliseconds - $res.ExitedAtMs) -ge $DrainBoundMs) { $res.DrainTimedOut = $true; break }
            if (-not $progress) { Start-Sleep -Milliseconds 2 }
        } else {
            $slice = if ($progress) { [uint32]0 } else { [uint32]5 }
            if (& $WaitSlice $slice) {
                $res.Exited = $true
                $res.ExitedAtMs = $Clock.ElapsedMilliseconds
                if ($OnExited) { & $OnExited }
            } elseif (-not $res.DeadlineFired -and $Clock.ElapsedMilliseconds -ge $DeadlineMs) {
                $res.DeadlineFired = $true
                $firedAt = $Clock.ElapsedMilliseconds
                if ($OnDeadline) { & $OnDeadline }
            } elseif ($res.DeadlineFired -and ($Clock.ElapsedMilliseconds - $firedAt) -ge $KillBoundMs) {
                $res.Stuck = $true; break
            }
        }
    }
    $res.OutPending = ($null -ne $tO)
    $res.ErrPending = ($null -ne $tE)
    return [pscustomobject]$res
}

# ------------------------------------------ main ---------------------------------------------

function Test-ArWindows {
    return (($PSVersionTable.PSEdition -eq 'Desktop') -or
        (($null -ne (Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue)) -and (Get-Variable -Name IsWindows -ValueOnly)))
}

function Invoke-WrappedCollector {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$CollectorPath,
        [ValidateRange(1, 86400)][int]$TimeoutSecs = 60,
        [string]$Slug,
        [Alias('Host')][string]$TargetHost,
        [string]$InvocationId = $env:ARANUM_INVOCATION_ID,
        [hashtable]$CollectorParameters,
        [string[]]$CollectorArguments,
        [ValidateSet('Shim', 'Direct')][string]$LaunchMode = 'Shim',
        [ValidateSet('WindowsPowerShell', 'Pwsh')][string]$ChildHost = 'WindowsPowerShell',
        [string]$RunDir = $env:ARANUM_RUN_DIR,
        [ValidateSet('Auto', 'Win32', 'Portable')][string]$LaunchBackend = 'Auto',
        [switch]$NoForward,
        [switch]$KeepIo,
        [switch]$DisableJobObject,
        [scriptblock]$OnChildSuspended
    )
    $ErrorActionPreference = 'Stop'
    $onWindows = Test-ArWindows

    # ---- preconditions that REFUSE (no record, caller maps to exit 3) -------------------------
    if ([string]::IsNullOrEmpty($RunDir) -or -not (Test-Path -LiteralPath $RunDir -PathType Container)) {
        Stop-ArWith ArRefused 'ARANUM_RUN_DIR is unset or not an existing directory (the wrapper never falls back to %TEMP%).'
    }
    $RunDir = (Resolve-Path -LiteralPath $RunDir).ProviderPath
    $slugResolved = Get-ArCollectorSlug -Path $CollectorPath -SlugOverride $Slug
    if (-not $slugResolved) { Stop-ArWith ArRefused "Collector basename/slug is not an allowed slug: '$CollectorPath' / '$Slug'." }
    if (-not [regex]::IsMatch([string]$InvocationId, $script:ArUuidRegex)) {
        Stop-ArWith ArRefused 'ARANUM_INVOCATION_ID / -InvocationId must be a UUID.'
    }
    $inv = [string]$InvocationId
    if (-not $TargetHost) { $TargetHost = $env:ARANUM_WRAPPER_HOST }        # the parameter wins; the env var is the fallback
    $hostKind = Get-ArHostKind -HostString $TargetHost
    if (-not $hostKind) { Stop-ArWith ArRefused 'host_slug_invalid: -Host matches no ADDENDUM-03 s3.5 host production.' }
    try { $hostSlug = ConvertTo-ArHostSlug -HostString $TargetHost -Decode:($hostKind -ne 'ipv6') }
    catch { Stop-ArWith ArRefused ('host_slug_invalid: ' + $_.Exception.Message) }
    $backend = $LaunchBackend
    if ($backend -eq 'Auto') { $backend = if ($onWindows) { 'Win32' } else { 'Portable' } }
    if ($backend -eq 'Win32' -and -not $onWindows) { Stop-ArWith ArRefused 'LaunchBackend Win32 needs Windows (CreateProcessW).' }

    # ---- evidence paths + the sidecar, opened ONCE --------------------------------------------
    $hostDir = Join-Path $RunDir $hostSlug
    $sidecarPath = Join-Path $hostDir 'wrapper-results.log'
    $findingsPath = Join-Path $hostDir 'winenum.txt'
    try { [void][System.IO.Directory]::CreateDirectory($hostDir) }
    catch { Stop-ArWith ArRecordFailed "cannot create host directory: $($_.Exception.Message)" }

    $r = [ordered]@{
        Slug = $slugResolved; Host = $TargetHost; HostSlug = $hostSlug; Inv = $inv
        Status = 'error'; Rc = '-'; DurMs = [int64]0; BytesOut = [int64]0; BytesErr = [int64]0
        WatchdogFired = $false; LaunchError = $null; JobAssigned = $false; Line = $null; BeginLine = $null
        SidecarPath = $sidecarPath; FindingsPath = $findingsPath; SidecarWritten = $false; ForwardError = $null
        DrainTimedOut = $false; ChildPid = $null; Backend = $backend; LaunchMode = $LaunchMode
    }

    $sidecarFs = $null; $sidecar = $null; $findings = $null; $stderrDst = $null
    $child = $null; $envBlock = $null
    # Per-invocation scratch (shim + params) lives in $RunDir\.wrap-<slug>.<inv>, the same `.wrap-*` family the
    # driver sweeps at run start and end (ADR-008 s2.6), so a wrapper that is killed cannot leak it for good.
    $ioDir = Join-Path $RunDir ".wrap-$slugResolved.$inv"
    $fShim = Join-Path $ioDir 'shim.ps1'
    $fPrm  = Join-Path $ioDir 'params.json'
    $prevEnc = $null
    try { $prevEnc = [Console]::OutputEncoding } catch { }
    try {
        try {
            $sidecarFs = New-Object System.IO.FileStream($sidecarPath, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
            $sidecar = New-Object System.IO.StreamWriter($sidecarFs, $script:ArUtf8)
            $sidecar.NewLine = "`n"                                          # LF, never the platform CRLF
            $sidecar.AutoFlush = $true
        } catch { Stop-ArWith ArRecordFailed "cannot open the sidecar: $($_.Exception.Message)" }
        $writeRecord = {
            param([string]$Line)
            $sidecar.WriteLine($Line)
            try { $sidecarFs.Flush($true) } catch { }
        }
        $r.BeginLine = Format-ArBeginLine -Slug $slugResolved -Inv $inv -HostString $TargetHost
        try { & $writeRecord $r.BeginLine } catch { Stop-ArWith ArRecordFailed "cannot write BEGIN: $($_.Exception.Message)" }

        # Boundary line: ONE short-lived append-by-path, before the child exists and before the long-lived
        # findings stream is opened (that stream denies other writers). An LF is added first when the previous
        # collector left a partial last line, so a boundary can never glue onto it.
        $boundary = "--- collector=$slugResolved inv=$inv ---`n"
        try {
            if (Test-ArEndsWithoutLf -Path $findingsPath) { $boundary = "`n" + $boundary }
            [System.IO.File]::AppendAllText($findingsPath, $boundary, $script:ArUtf8)
            $findings = New-Object System.IO.FileStream($findingsPath, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
        } catch { $r.LaunchError = "findings stream unavailable: $($_.Exception.Message)"; $r.ForwardError = $r.LaunchError }

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        if (-not $r.LaunchError) {
            if (-not (Test-Path -LiteralPath $CollectorPath -PathType Leaf)) {
                $r.LaunchError = "collector not found: $CollectorPath"
            } else {
                $collectorFull = (Resolve-Path -LiteralPath $CollectorPath).ProviderPath

                # ---- the child command line (single pre-quoted string) ----------------------------
                if (-not $onWindows -or $ChildHost -eq 'Pwsh') {
                    $hostExe = (Get-Command pwsh -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
                } else {
                    $sub = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { 'Sysnative' } else { 'System32' }
                    $hostExe = Join-Path $env:SystemRoot "$sub\WindowsPowerShell\v1.0\powershell.exe"   # absolute: no PATH/cwd lookup
                }
                $argv = New-Object System.Collections.ArrayList
                foreach ($a in @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-OutputFormat', 'Text', '-File')) { [void]$argv.Add($a) }
                if ($LaunchMode -eq 'Shim') {
                    [void][System.IO.Directory]::CreateDirectory($ioDir)
                    [System.IO.File]::WriteAllText($fShim, $script:ArShimText, $script:ArUtf8)
                    [void]$argv.Add((ConvertTo-ArWinArg $fShim))
                    [void]$argv.Add('-ArCollector'); [void]$argv.Add((ConvertTo-ArWinArg $collectorFull))
                    if ($CollectorParameters -and $CollectorParameters.Count -gt 0) {
                        $json = $CollectorParameters | ConvertTo-Json -Depth 4 -Compress
                        [System.IO.File]::WriteAllText($fPrm, $json, $script:ArUtf8)
                        [void]$argv.Add('-ArParamsFile'); [void]$argv.Add((ConvertTo-ArWinArg $fPrm))
                    }
                } else {
                    [void]$argv.Add((ConvertTo-ArWinArg $collectorFull))
                    foreach ($t in @($CollectorArguments)) { if ($null -ne $t) { [void]$argv.Add((ConvertTo-ArWinArg $t)) } }
                }
                $argString = ($argv -join ' ')

                # ---- the scrubbed environment (control plane removed, gates + everything else kept) ---
                $envDict = New-ArChildEnvironment
                $suspendedHook = {
                    param([int]$ChildPid)
                    & $writeRecord ("child-suspended inv=$inv")
                    if ($OnChildSuspended) { & $OnChildSuspended $ChildPid }
                }
                $sw.Restart()
                if ($backend -eq 'Win32') {
                    $envBlock = ConvertTo-ArEnvBlock -Environment $envDict
                    $cmdLine = (ConvertTo-ArWinArg $hostExe) + ' ' + $argString
                    $child = Start-ArWin32Child -ExePath $hostExe -CommandLine $cmdLine -EnvBlock $envBlock `
                        -WorkingDirectory $RunDir -UseJob:(-not $DisableJobObject) -OnSuspended $suspendedHook
                } else {
                    $child = Start-ArPortableChild -ExePath $hostExe -ArgumentString $argString -Environment $envDict `
                        -WorkingDirectory $RunDir -OnSuspended $suspendedHook
                }
                if ($child.LaunchError) { $r.LaunchError = [string]$child.LaunchError; $child = $null }
            }
        }

        if ($child) {
            $r.ChildPid = $child.Pid
            $r.JobAssigned = [bool]$child.JobAssigned
            if ($backend -eq 'Win32' -and -not $child.Breakaway) {
                Write-ArDiag -Level 'NOTE' -Code 'breakaway_denied' -Detail 'enclosing job forbids CREATE_BREAKAWAY_FROM_JOB; child runs in a nested job' -Slug $slugResolved -Inv $inv
            }
            if (-not $NoForward) { try { $stderrDst = [Console]::OpenStandardError() } catch { $stderrDst = $null } }
            $pump = Invoke-ArPump -OutSrc $child.OutStream -ErrSrc $child.ErrStream -OutDst $findings -ErrDst $stderrDst `
                -WaitSlice $child.Wait -OnExited $child.Reap -OnDeadline $child.Kill -Clock $sw `
                -DeadlineMs ([int64]$TimeoutSecs * 1000)
            $r.WatchdogFired = [bool]$pump.DeadlineFired
            $r.DurMs = [int64]$(if ($pump.ExitedAtMs -ge 0) { $pump.ExitedAtMs } else { $sw.ElapsedMilliseconds })
            $r.BytesOut = [int64]$pump.BytesOut
            $r.BytesErr = [int64]$pump.BytesErr
            $r.DrainTimedOut = [bool]$pump.DrainTimedOut -or [bool]$pump.Stuck
            if ($pump.WriteError) { $r.ForwardError = [string]$pump.WriteError }
            if ($r.DrainTimedOut) { Write-ArDiag -Level 'NOTE' -Code 'drain_timeout' -Detail 'output pipes did not reach EOF' -Slug $slugResolved -Inv $inv }
            $ec = $null
            if (-not $pump.DeadlineFired -and $pump.Exited) { $ec = & $child.GetExitCode }
            $st = Get-ArCollectorStatus -WatchdogFired $r.WatchdogFired -ExitCode $ec -LaunchFailed $false
            $r.Status = $st.Status; $r.Rc = $st.Rc
            # A read left pending by a cut-short drain cannot be cancelled safely: leave those streams alone.
            if (-not $pump.OutPending) { try { $child.OutStream.Dispose() } catch { } }
            if (-not $pump.ErrPending) { try { $child.ErrStream.Dispose() } catch { } }
        } else {
            # Launch failure (ADDENDUM-02 s3.1 rule 8): status=error rc=- dur_ms=0 bytes_out=0 bytes_err=0.
            $st = Get-ArCollectorStatus -WatchdogFired $false -ExitCode $null -LaunchFailed $true
            $r.Status = $st.Status; $r.Rc = $st.Rc
            $r.DurMs = [int64]0; $r.BytesOut = [int64]0; $r.BytesErr = [int64]0
            if ($r.LaunchError) { Write-ArDiag -Level 'NOTE' -Code 'launch_failed' -Detail $r.LaunchError -Slug $slugResolved -Inv $inv }
        }
        if ($findings) { try { $findings.Flush($true) } catch { } }

        $r.Line = Format-ArResultLine -Slug $slugResolved -Status $r.Status -Rc $r.Rc -DurMs $r.DurMs `
            -BytesOut $r.BytesOut -BytesErr $r.BytesErr -Inv $inv
        try { & $writeRecord $r.Line; $r.SidecarWritten = $true } catch { $r.SidecarWritten = $false }
    } finally {
        if ($child) { try { & $child.Dispose } catch { } }
        if ($findings) { try { $findings.Dispose() } catch { } }
        if ($sidecar) { try { $sidecar.Dispose() } catch { } }
        elseif ($sidecarFs) { try { $sidecarFs.Dispose() } catch { } }
        try {
            if ($prevEnc -and ([Console]::OutputEncoding.CodePage -ne $prevEnc.CodePage)) { [Console]::OutputEncoding = $prevEnc }
        } catch { }
        if (-not $KeepIo) {
            Remove-Item -LiteralPath $ioDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    return [pscustomobject]$r
}

# ---------------------------------- script entry point ---------------------------------------
# Dot-sourcing with no -CollectorPath only defines the functions above.
if ($CollectorPath) {
    try {
        $__arRes = Invoke-WrappedCollector @PSBoundParameters
    } catch {
        $__arId = $_.FullyQualifiedErrorId
        [Console]::Error.WriteLine('aranum-wrapper: refused: ' + $_.Exception.Message)
        if ($__arId -eq 'ArRecordFailed') { exit 5 }
        exit 3
    }
    if (-not $__arRes.SidecarWritten) { exit 5 }
    if ($__arRes.ForwardError -or $__arRes.DrainTimedOut) { exit 4 }
    exit 0
}
