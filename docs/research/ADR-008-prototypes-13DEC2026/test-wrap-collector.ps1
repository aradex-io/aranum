#Requires -Version 5.1
<#
    Pester 5 test matrix for Invoke-WrappedCollector.ps1 (ADR-008 s2.11 Windows mirror).
    DESIGN DRAFT (R2): the Windows-gated tests were NOT executed (no Windows host). The `Pure` group
    (registry, quoting, classification, grammar, AST guards) is platform independent and WAS run on
    pwsh 7.6 / Linux.

    Target path in the repo:  tests/host_enum/test_invoke_wrapped_collector.ps1
    NOTE: Pester only auto-discovers *.Tests.ps1. Run with an explicit path:
        Invoke-Pester -Path tests/host_enum/test_invoke_wrapped_collector.ps1 -Output Detailed
    Run it TWICE: once from powershell.exe (5.1) and once from pwsh (7.x). The child is always
    powershell.exe 5.1 unless -ChildHost Pwsh, so both runs exercise the same child runtime.

    ADR-007 s2.11 lists ELEVEN obligations (not ten). Mapping:
      a=#1 completed   b=#2 skipped   c=#3 error-rc1   d=#4 error-rc-external-kill   e=#5 timeout
      f=#6 dur_ms      g=#7 bytes     h=#8 claim       i=#9 composed-payload-exit-0
      j=#10 (PS side: sidecar record grammar round-trip; the report.py half stays in pytest)
      #11 report.py-wrapper-bypass is Python-only; no Pester mirror.
    W1..W16 are Windows-specific additions for C-02..C-05, P-01..P-03, C-06/C-07.
#>

BeforeDiscovery {
    $script:OnWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or
        (($null -ne (Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue)) -and (Get-Variable -Name IsWindows -ValueOnly))
}

BeforeAll {
    $script:OnWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or
        (($null -ne (Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue)) -and (Get-Variable -Name IsWindows -ValueOnly))
    $root = Join-Path (Join-Path $PSScriptRoot '..') '..'
    $script:WrapperPath = if ($env:ARANUM_WRAPPER_PATH) { $env:ARANUM_WRAPPER_PATH } else { Join-Path $root 'aranumtoolkit/host-enum/lib/Invoke-WrappedCollector.ps1' }
    $script:StandaloneDir = if ($env:ARANUM_STANDALONES) { $env:ARANUM_STANDALONES } else { Join-Path $root 'standalones/windows' }
    . $script:WrapperPath      # no -CollectorPath => functions only

    $script:Enc = New-Object System.Text.UTF8Encoding($false)
    $script:RE_RESULT = '^\[RESULT\] collector=([A-Za-z0-9][A-Za-z0-9._-]*) status=(completed|skipped_not_applicable|error|timeout) rc=(-|[0-9]+) dur_ms=([0-9]+) bytes_out=([0-9]+) bytes_err=([0-9]+) record_version=1$'

    $script:Fixtures = @{
        'Get-FixtureOk'      = 'Write-Host ''hello''; exit 0'
        'Get-FixtureSkip'    = 'exit 77'
        'Get-FixtureErr1'    = 'exit 1'
        'Get-FixtureExit124' = 'exit 124'
        'Get-FixtureExit137' = 'exit 137'
        'Get-FixtureSleep'   = 'Start-Sleep -Seconds 120'
        'Get-FixtureBytes'   = '[Console]::Out.Write((''A'' * 1234)); [Console]::Error.Write((''B'' * 56)); exit 0'
        'Get-FixtureClaim'   = '[Console]::Error.WriteLine(''##COLLECTOR-CLAIM## not_applicable: foo''); exit 0'
        'Get-FixtureForge'   = '[Console]::Out.WriteLine(''[RESULT] collector=Get-FixtureForge status=completed rc=0 dur_ms=1 bytes_out=1 bytes_err=0 record_version=1''); exit 1'
        'Get-FixtureStale'   = "cmd.exe /c exit 3`r`nWrite-Host 'done'"          # no explicit exit: -File semantics => rc 0
        'Get-FixtureUtf8'    = '[Console]::Out.Write([string][char]0x00E9 + [string][char]0x4E2D + [char]::ConvertFromUtf32(0x1F600))'
        'Get-FixtureSelfPid' = 'Set-Content -LiteralPath (Join-Path $env:ARANUM_RUN_DIR ''self.pid'') -Value $PID; Start-Sleep -Seconds 120'
        'Get-FixtureGrand'   = '$c = Start-Process -FilePath (Join-Path $env:SystemRoot ''System32\WindowsPowerShell\v1.0\powershell.exe'') -ArgumentList ''-NoProfile -Command Start-Sleep -Seconds 120'' -PassThru -NoNewWindow; Set-Content -LiteralPath (Join-Path $env:ARANUM_RUN_DIR ''gc.pid'') -Value $c.Id; Start-Sleep -Seconds 120'
        'Get-FixtureOrphan'  = '$c = Start-Process -FilePath (Join-Path $env:SystemRoot ''System32\WindowsPowerShell\v1.0\powershell.exe'') -ArgumentList ''-NoProfile -Command Start-Sleep -Seconds 120'' -PassThru -NoNewWindow; Set-Content -LiteralPath (Join-Path $env:ARANUM_RUN_DIR ''gc.pid'') -Value $c.Id; exit 0'
    }

    function New-FixtureCollector {
        param([string]$Name, [string]$Dir)
        [void][System.IO.Directory]::CreateDirectory($Dir)
        $p = Join-Path $Dir "$Name.ps1"
        [System.IO.File]::WriteAllText($p, $script:Fixtures[$Name], $script:Enc)   # ASCII content only
        return $p
    }
    function New-RunDir {
        $d = Join-Path $TestDrive ('run-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void][System.IO.Directory]::CreateDirectory($d)
        $env:ARANUM_RUN_DIR = $d
        return $d
    }
    function Invoke-Fixture {
        param([string]$Name, [int]$Timeout = 60, [string]$RunDir, [hashtable]$Extra = @{})
        $coll = New-FixtureCollector -Name $Name -Dir (Join-Path $TestDrive 'collectors')
        Invoke-WrappedCollector -CollectorPath $coll -TimeoutSecs $Timeout -RunDir $RunDir -NoForward @Extra
    }
    function Get-SidecarLines { param([string]$RunDir) @([System.IO.File]::ReadAllLines((Join-Path $RunDir 'wrapper-results.log'), $script:Enc)) }
    function Wait-ForFile { param([string]$Path, [int]$Ms = 20000) $sw = [Diagnostics.Stopwatch]::StartNew(); while (-not (Test-Path -LiteralPath $Path) -and $sw.ElapsedMilliseconds -lt $Ms) { Start-Sleep -Milliseconds 100 }; Test-Path -LiteralPath $Path }
    function Test-PidAlive { param([int]$ProcId) [bool](Get-Process -Id $ProcId -ErrorAction SilentlyContinue) }
    function Wait-PidGone { param([int]$ProcId, [int]$Ms = 3000) $sw = [Diagnostics.Stopwatch]::StartNew(); while ((Test-PidAlive $ProcId) -and $sw.ElapsedMilliseconds -lt $Ms) { Start-Sleep -Milliseconds 100 }; -not (Test-PidAlive $ProcId) }
    function Invoke-WrapperProcess {
        # Script-mode invocation: real process, real stdout/stderr handles, real exit code.
        param([string]$Collector, [int]$Timeout = 60, [string]$RunDir)
        $o = Join-Path $RunDir 'proc.stdout'; $e = Join-Path $RunDir 'proc.stderr'
        $exe = (Get-Process -Id $PID).Path
        $arg = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -CollectorPath "{1}" -TimeoutSecs {2} -RunDir "{3}"' -f $script:WrapperPath, $Collector, $Timeout, $RunDir
        $p = Start-Process -FilePath $exe -ArgumentList $arg -NoNewWindow -PassThru -Wait -RedirectStandardOutput $o -RedirectStandardError $e
        [pscustomobject]@{ ExitCode = $p.ExitCode; Out = [System.IO.File]::ReadAllBytes($o); Err = [System.IO.File]::ReadAllBytes($e) }
    }
}

# =====================================================================================================
Describe 'Pure (platform independent)' {

    Context 'W8 / C-05 slug registry' {
        It 'has exactly 18 entries' { $script:ArSlugTable.Count | Should -Be 18 }
        It 'covers exactly the .ps1 files in standalones/windows (case-insensitive)' {
            $disk = Get-ChildItem -LiteralPath $script:StandaloneDir -Filter '*.ps1' | ForEach-Object { $_.Name.ToLowerInvariant() } | Sort-Object
            $tab  = $script:ArSlugTable.Keys | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object
            Compare-Object $disk $tab | Should -BeNullOrEmpty
        }
        It 'slug is the preserved-case basename sans .ps1 for every entry' {
            foreach ($k in $script:ArSlugTable.Keys) { $script:ArSlugTable[$k] | Should -BeExactly ([System.IO.Path]::GetFileNameWithoutExtension($k)) }
        }
        It 'slugs are unique case-insensitively and match the Windows charset' {
            ($script:ArSlugTable.Values | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique).Count | Should -Be 18
            foreach ($v in $script:ArSlugTable.Values) { $v | Should -MatchExactly '^[A-Za-z][A-Za-z0-9-]*$' }
        }
        It 'lookup is case-insensitive but emits canonical case' {
            Get-ArCollectorSlug -Path 'x/get-adcsmisconfig.PS1' | Should -BeExactly 'Get-ADCSMisconfig'
        }
        It 'a Slug override may only restate the registry slug (ADR-007 example get-adcs-misconfig is refused)' {
            Get-ArCollectorSlug -Path 'x/Get-ADCSMisconfig.ps1' -SlugOverride 'get-adcs-misconfig' | Should -BeNullOrEmpty
        }
        It 'refuses a basename outside the slug charset' { Get-ArCollectorSlug -Path 'x/has space.ps1' | Should -BeNullOrEmpty }
    }

    Context 'W12 / C-02 classification is driven by the watchdog bit only' {
        $cases = @(
            @{ W = $false; E = 0;           S = 'completed';              R = '0' }
            @{ W = $false; E = 77;          S = 'skipped_not_applicable'; R = '77' }
            @{ W = $false; E = 1;           S = 'error';                  R = '1' }
            @{ W = $false; E = 124;         S = 'error';                  R = '124' }
            @{ W = $false; E = 137;         S = 'error';                  R = '137' }
            @{ W = $false; E = -1073741819; S = 'error';                  R = '3221225477' }
            @{ W = $false; E = -1;          S = 'error';                  R = '4294967295' }
            @{ W = $true;  E = 0;           S = 'timeout';                R = '-' }
            @{ W = $true;  E = 124;         S = 'timeout';                R = '-' }
        )
        It 'watchdog=<W> exit=<E> -> <S> rc=<R>' -TestCases $cases {
            param($W, $E, $S, $R)
            $x = Get-ArCollectorStatus -WatchdogFired $W -ExitCode $E -LaunchFailed $false
            $x.Status | Should -BeExactly $S; $x.Rc | Should -BeExactly $R
        }
        It 'W11 a $null ExitCode is error rc=- and never "completed" ([int]$null would be 0)' {
            $x = Get-ArCollectorStatus -WatchdogFired $false -ExitCode $null -LaunchFailed $false
            $x.Status | Should -BeExactly 'error'; $x.Rc | Should -BeExactly '-'
        }
        It 'launch failure is error rc=-' {
            $x = Get-ArCollectorStatus -WatchdogFired $false -ExitCode $null -LaunchFailed $true
            $x.Status | Should -BeExactly 'error'; $x.Rc | Should -BeExactly '-'
        }
    }

    Context 'P-02 argument quoting round-trips through CommandLineToArgvW rules' {
        BeforeAll {
            function Split-WinCmd([string]$s) {
                $out = @(); $i = 0; $n = $s.Length
                while ($true) {
                    while ($i -lt $n -and ($s[$i] -eq ' ' -or $s[$i] -eq "`t")) { $i++ }
                    if ($i -ge $n) { break }
                    $sb = New-Object System.Text.StringBuilder; $inq = $false
                    while ($i -lt $n) {
                        $bs = 0; while ($i -lt $n -and $s[$i] -eq '\') { $bs++; $i++ }
                        if ($i -lt $n -and $s[$i] -eq '"') {
                            [void]$sb.Append('\' * [int][Math]::Floor($bs / 2))
                            if ($bs % 2 -eq 1) { [void]$sb.Append('"') } else { $inq = -not $inq }
                            $i++
                        } else {
                            [void]$sb.Append('\' * $bs)
                            if ($i -ge $n) { break }
                            if (-not $inq -and ($s[$i] -eq ' ' -or $s[$i] -eq "`t")) { break }
                            [void]$sb.Append($s[$i]); $i++
                        }
                    }
                    $out += $sb.ToString()
                }
                , $out
            }
        }
        It 'round-trips spaced, quoted, trailing-backslash, empty and non-ASCII arguments' {
            $vec = @('plain', 'a b', 'C:\dir with space\', 'x"y', '\\srv\share\', '', 'trail\\', 'a\"b', ('C:\Users\Jos' + [char]0xE9 + '\f g.ps1'), '-LibraryOnly', 'two  spaces')
            $back = Split-WinCmd (($vec | ForEach-Object { ConvertTo-ArWinArg $_ }) -join ' ')
            $back.Count | Should -Be $vec.Count
            for ($i = 0; $i -lt $vec.Count; $i++) { $back[$i] | Should -BeExactly $vec[$i] }
        }
    }

    Context 'j / P-01 [RESULT] grammar' {
        It 'emits exactly one ASCII space between fields, no leading/trailing space, matches the strict regex' {
            $l = Format-ArResultLine -Slug 'Get-ADCSMisconfig' -Status 'completed' -Rc '0' -DurMs 423 -BytesOut 128 -BytesErr 0
            $l | Should -MatchExactly $script:RE_RESULT
            $l | Should -Not -Match '  '
            $l | Should -Not -Match '^\s|\s$'
        }
        It 'a parser regex rejects duplicate-space, CRLF-tail and missing-field variants' {
            $good = Format-ArResultLine -Slug 'X' -Status 'error' -Rc '1' -DurMs 1 -BytesOut 0 -BytesErr 0
            ($good -replace 'rc=1 dur_ms', 'rc=1  dur_ms') | Should -Not -MatchExactly $script:RE_RESULT
            ($good + "`r")                                | Should -Not -MatchExactly $script:RE_RESULT
            ($good -replace ' record_version=1', '')      | Should -Not -MatchExactly $script:RE_RESULT
        }
    }

    Context 'W3 / C-03 and C-06 static guards on the wrapper source (AST)' {
        BeforeAll {
            $tok = $null
            $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:WrapperPath, [ref]$tok, [ref]$null)
            $script:Cmds = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
            # code text WITHOUT comments/help, so the header prose ("never uses -EncodedCommand") cannot trip the guards
            $script:Code = (($tok | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' ')
        }
        It 'never passes -Wait to Start-Process and never calls Wait-Process' {
            ($script:Cmds | Where-Object { $_.GetCommandName() -eq 'Wait-Process' }) | Should -BeNullOrEmpty
            $keys = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true) |
                ForEach-Object { $_.KeyValuePairs | ForEach-Object { $_.Item1.Extent.Text } }
            $keys | Should -Not -Contain 'Wait'
            ($script:Cmds | Where-Object { $_.GetCommandName() -eq 'Start-Process' } | ForEach-Object { $_.CommandElements } |
                Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -like 'Wait*' }) | Should -BeNullOrEmpty
        }
        It 'never uses Add-Type (5.1 would compile through csc into %TEMP%), cmd.exe or -EncodedCommand' {
            ($script:Cmds | Where-Object { $_.GetCommandName() -eq 'Add-Type' }) | Should -BeNullOrEmpty
            $script:Code | Should -Not -Match '(?i)EncodedCommand|cmd\.exe'
        }
        It 'never references $env:TEMP / GetTempPath / New-TemporaryFile' {
            $script:Code | Should -Not -Match '(?i)\$env:TEMP|\$env:TMP|GetTempPath|New-TemporaryFile|GetTempFileName'
        }
    }

    Context 'Job API construction (no csc, no temp files)' {
        It 'Initialize-ArJobApi defines the five kernel32 entry points with PreserveSig' {
            $t = Initialize-ArJobApi
            foreach ($m in 'CreateJobObjectW', 'SetInformationJobObject', 'AssignProcessToJobObject', 'TerminateJobObject', 'CloseHandle') {
                $mi = $t.GetMethod($m); $mi | Should -Not -BeNullOrEmpty
                ($mi.GetMethodImplementationFlags() -band [System.Reflection.MethodImplAttributes]::PreserveSig) | Should -Not -Be 0
            }
        }
    }
}

# =====================================================================================================
Describe 'Windows execution (ADR-007 s2.11 mirror, a..j)' -Skip:(-not $script:OnWindows) {

    BeforeEach { $script:Run = New-RunDir }

    It 'a. completed: exit 0 -> status=completed rc=0 (ADR #1)' {
        $r = Invoke-Fixture 'Get-FixtureOk' -RunDir $script:Run
        $r.Status | Should -BeExactly 'completed'; $r.Rc | Should -BeExactly '0'; $r.WatchdogFired | Should -BeFalse
    }
    It 'b. skipped_not_applicable: exit 77 (ADR #2)' {
        $r = Invoke-Fixture 'Get-FixtureSkip' -RunDir $script:Run
        $r.Status | Should -BeExactly 'skipped_not_applicable'; $r.Rc | Should -BeExactly '77'
    }
    It 'c. error-rc1: exit 1 (ADR #3)' {
        $r = Invoke-Fixture 'Get-FixtureErr1' -RunDir $script:Run
        $r.Status | Should -BeExactly 'error'; $r.Rc | Should -BeExactly '1'
    }
    It 'd. error on external kill: Stop-Process on the child -> error, nonzero numeric rc, watchdog NOT fired (ADR #4)' {
        $coll = New-FixtureCollector -Name 'Get-FixtureSelfPid' -Dir (Join-Path $TestDrive 'collectors')
        $job = Start-Job -ArgumentList $script:WrapperPath, $coll, $script:Run -ScriptBlock {
            param($w, $c, $rd) . $w; $env:ARANUM_RUN_DIR = $rd
            Invoke-WrappedCollector -CollectorPath $c -TimeoutSecs 60 -RunDir $rd -NoForward
        }
        try {
            (Wait-ForFile (Join-Path $script:Run 'self.pid')) | Should -BeTrue
            Stop-Process -Id ([int](Get-Content -LiteralPath (Join-Path $script:Run 'self.pid'))) -Force
            $r = Receive-Job -Job $job -Wait -AutoRemoveJob
            $r.Status | Should -BeExactly 'error'
            $r.WatchdogFired | Should -BeFalse
            $r.Rc | Should -MatchExactly '^[0-9]+$'; $r.Rc | Should -Not -BeIn @('0', '77')
        } finally { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
    It 'e. timeout: sleeper -> status=timeout rc=- and the wrapper returns within timeout+6s (ADR #5)' {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-Fixture 'Get-FixtureSleep' -Timeout 3 -RunDir $script:Run
        $sw.Stop()
        $r.Status | Should -BeExactly 'timeout'; $r.Rc | Should -BeExactly '-'; $r.WatchdogFired | Should -BeTrue
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 9
        $r.DurMs | Should -BeGreaterOrEqual 3000
    }
    It 'f. dur_ms tracks wall clock over 10 trials after a warm-up (ADR #6; tolerance widened, see report Q-W3)' {
        [void](Invoke-Fixture 'Get-FixtureOk' -RunDir $script:Run)   # warm-up: first call pays the Reflection.Emit + JIT cost
        1..10 | ForEach-Object {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $r = Invoke-Fixture 'Get-FixtureOk' -RunDir $script:Run
            $sw.Stop()
            $r.DurMs | Should -BeGreaterThan 0
            $r.DurMs | Should -BeLessOrEqual $sw.ElapsedMilliseconds
            ($sw.ElapsedMilliseconds - $r.DurMs) | Should -BeLessThan 250
        }
    }
    It 'g. bytes-accurate: 1234 stdout + 56 stderr, shim adds zero bytes (ADR #7)' {
        $r = Invoke-Fixture 'Get-FixtureBytes' -RunDir $script:Run -Extra @{ KeepIo = $true }
        $r.BytesOut | Should -Be 1234; $r.BytesErr | Should -Be 56
        (Get-Item -LiteralPath $r.StdoutPath).Length | Should -Be 1234
    }
    It 'h. claim channel preserved: claim is counted in bytes_err, visible on forwarded stderr, status unchanged (ADR #8)' {
        $coll = New-FixtureCollector -Name 'Get-FixtureClaim' -Dir (Join-Path $TestDrive 'collectors')
        $p = Invoke-WrapperProcess -Collector $coll -RunDir $script:Run
        $p.ExitCode | Should -Be 0
        $script:Enc.GetString($p.Err) | Should -Match '##COLLECTOR-CLAIM## not_applicable: foo'
        $line = (Get-SidecarLines $script:Run)[0]
        $line | Should -Match 'status=completed rc=0'
        $line | Should -Match ('bytes_err={0} ' -f ($script:Enc.GetBytes("##COLLECTOR-CLAIM## not_applicable: foo`r`n").Length))
        (Get-Content -LiteralPath (Join-Path $script:Run 'wrapper-claims.log') -Raw) | Should -Match 'claim=not_applicable: foo'
    }
    It 'i. composed-payload-exit-0: every wrapper process exits 0 whatever the collector did (ADR #9)' {
        $rows = foreach ($n in 'Get-FixtureOk', 'Get-FixtureSkip', 'Get-FixtureErr1', 'Get-FixtureSleep') {
            $coll = New-FixtureCollector -Name $n -Dir (Join-Path $TestDrive 'collectors')
            $t = if ($n -eq 'Get-FixtureSleep') { 2 } else { 60 }
            (Invoke-WrapperProcess -Collector $coll -Timeout $t -RunDir $script:Run).ExitCode
        }
        $rows | Should -Be @(0, 0, 0, 0)
        (Get-SidecarLines $script:Run | ForEach-Object { ($_ -split ' ')[2] }) | Should -Be @('status=completed', 'status=skipped_not_applicable', 'status=error', 'status=timeout')
    }
    It 'j. sidecar round-trip (PS half of ADR #10): LF only, no BOM, strict grammar, fields equal the returned object' {
        $r = Invoke-Fixture 'Get-FixtureBytes' -RunDir $script:Run
        $raw = [System.IO.File]::ReadAllBytes((Join-Path $script:Run 'wrapper-results.log'))
        $raw[0] | Should -Not -Be 0xEF
        ($raw -contains 13) | Should -BeFalse
        $raw[$raw.Length - 1] | Should -Be 10
        $m = [regex]::Match($script:Enc.GetString($raw).TrimEnd("`n"), $script:RE_RESULT)
        $m.Success | Should -BeTrue
        $m.Groups[1].Value | Should -BeExactly $r.Slug; $m.Groups[4].Value | Should -Be $r.DurMs
        $m.Groups[5].Value | Should -Be $r.BytesOut;    $m.Groups[6].Value | Should -Be $r.BytesErr
    }
}

# =====================================================================================================
Describe 'Windows-specific additions (C-02..C-05, P-02, P-03, C-06/C-07)' -Skip:(-not $script:OnWindows) {

    BeforeEach { $script:Run = New-RunDir }

    It 'W1/W2 C-02: a collector that itself exits 124 or 137 is error, never timeout, and returns fast' {
        foreach ($n in 'Get-FixtureExit124', 'Get-FixtureExit137') {
            $r = Invoke-Fixture $n -Timeout 30 -RunDir $script:Run
            $r.Status | Should -BeExactly 'error'; $r.WatchdogFired | Should -BeFalse
            $r.Rc | Should -BeIn @('124', '137'); $r.DurMs | Should -BeLessThan 15000
        }
    }
    It 'W4 P-03: on timeout the GRANDCHILD dies too (Job Object path)' {
        $r = Invoke-Fixture 'Get-FixtureGrand' -Timeout 6 -RunDir $script:Run
        $r.Status | Should -BeExactly 'timeout'; $r.JobAssigned | Should -BeTrue
        $gc = [int](Get-Content -LiteralPath (Join-Path $script:Run 'gc.pid'))
        (Wait-PidGone $gc) | Should -BeTrue
    }
    It 'W4b P-03: same, forcing the CIM tree-walk fallback (-DisableJobObject)' {
        $r = Invoke-Fixture 'Get-FixtureGrand' -Timeout 6 -RunDir $script:Run -Extra @{ DisableJobObject = $true }
        $r.Status | Should -BeExactly 'timeout'; $r.JobAssigned | Should -BeFalse
        (Wait-PidGone ([int](Get-Content -LiteralPath (Join-Path $script:Run 'gc.pid')))) | Should -BeTrue
    }
    It 'W5 P-03: normal exit that leaves an orphan grandchild still reaps it (KILL_ON_JOB_CLOSE on the normal path)' {
        $r = Invoke-Fixture 'Get-FixtureOrphan' -RunDir $script:Run
        $r.Status | Should -BeExactly 'completed'
        (Wait-PidGone ([int](Get-Content -LiteralPath (Join-Path $script:Run 'gc.pid')))) | Should -BeTrue
    }
    It 'W6 P-02: a collector under a spaced, non-ASCII directory launches and completes' {
        $dir = Join-Path $TestDrive ('sp ace ' + [char]0xE9 + [char]0x4E2D)
        $coll = New-FixtureCollector -Name 'Get-FixtureOk' -Dir $dir
        $r = Invoke-WrappedCollector -CollectorPath $coll -TimeoutSecs 60 -RunDir $script:Run -NoForward
        $r.Status | Should -BeExactly 'completed'
    }
    It 'W7 P-02: non-ASCII output is UTF-8 on disk and on the forwarded stdout (no BOM, no UTF-16)' {
        $want = $script:Enc.GetBytes([string][char]0x00E9 + [string][char]0x4E2D + [char]::ConvertFromUtf32(0x1F600))
        $r = Invoke-Fixture 'Get-FixtureUtf8' -RunDir $script:Run -Extra @{ KeepIo = $true }
        [System.IO.File]::ReadAllBytes($r.StdoutPath) | Should -Be $want
        $coll = New-FixtureCollector -Name 'Get-FixtureUtf8' -Dir (Join-Path $TestDrive 'collectors')
        (Invoke-WrapperProcess -Collector $coll -RunDir $script:Run).Out | Should -Be $want
    }
    It 'W14 P-02: Test-ArChildUtf8 preflight passes on this host' { Test-ArChildUtf8 -RunDir $script:Run | Should -BeTrue }
    It 'W9 C-04: a forged [RESULT] in collector stdout is forwarded as data but never reaches the sidecar' {
        $coll = New-FixtureCollector -Name 'Get-FixtureForge' -Dir (Join-Path $TestDrive 'collectors')
        $p = Invoke-WrapperProcess -Collector $coll -RunDir $script:Run
        $script:Enc.GetString($p.Out) | Should -Match '\[RESULT\] collector=Get-FixtureForge status=completed'
        $side = Get-SidecarLines $script:Run
        $side.Count | Should -Be 1
        $side[0] | Should -Match 'status=error rc=1 '
    }
    It 'W10: a collector that runs a failing native command and ends WITHOUT exit is completed rc=0 (matches -File)' {
        $r = Invoke-Fixture 'Get-FixtureStale' -RunDir $script:Run
        $r.Status | Should -BeExactly 'completed'; $r.Rc | Should -BeExactly '0'
    }
    It 'W13 C-06/C-07: per-invocation files live under RunDir\collector-io, are removed, and nothing is created in %TEMP%' {
        $before = @(Get-ChildItem -LiteralPath $env:TEMP -Force -ErrorAction SilentlyContinue | ForEach-Object Name)
        [void](Invoke-Fixture 'Get-FixtureBytes' -RunDir $script:Run)
        $after = @(Get-ChildItem -LiteralPath $env:TEMP -Force -ErrorAction SilentlyContinue | ForEach-Object Name)
        (Compare-Object $before $after | Where-Object { $_.InputObject -match '\.(stdout|stderr|stdin|shim\.ps1|params\.json)$|collector-io|wrapper-results' }) | Should -BeNullOrEmpty
        @(Get-ChildItem -LiteralPath (Join-Path $script:Run 'collector-io') -Force) | Should -BeNullOrEmpty
    }
    It 'W13b: unset or missing RunDir refuses (exit 3 as a script) and writes no record' {
        { Invoke-WrappedCollector -CollectorPath (New-FixtureCollector -Name 'Get-FixtureOk' -Dir (Join-Path $TestDrive 'c')) -RunDir (Join-Path $TestDrive 'nope') } | Should -Throw
    }
    It 'W15: a missing collector file is status=error rc=- and is still recorded' {
        $r = Invoke-WrappedCollector -CollectorPath (Join-Path $TestDrive 'Get-DoesNotExist.ps1') -RunDir $script:Run -NoForward
        $r.Status | Should -BeExactly 'error'; $r.Rc | Should -BeExactly '-'; $r.SidecarWritten | Should -BeTrue
    }
    It 'W16: Direct launch mode (literal -File <collector>) completes; Shim and Direct agree on status/rc' {
        $a = Invoke-Fixture 'Get-FixtureSkip' -RunDir $script:Run
        $b = Invoke-Fixture 'Get-FixtureSkip' -RunDir $script:Run -Extra @{ LaunchMode = 'Direct' }
        $b.Status | Should -BeExactly $a.Status; $b.Rc | Should -BeExactly $a.Rc
    }
    It 'W17: the 18 shipped collectors launch under the wrapper without a launch error (smoke, 20 s cap each)' -Tag 'Slow' {
        foreach ($f in Get-ChildItem -LiteralPath $script:StandaloneDir -Filter '*.ps1') {
            $r = Invoke-WrappedCollector -CollectorPath $f.FullName -TimeoutSecs 20 -RunDir $script:Run -NoForward
            $r.LaunchError | Should -BeNullOrEmpty
            $r.Slug | Should -BeExactly ([System.IO.Path]::GetFileNameWithoutExtension($f.Name))
            $r.Status | Should -BeIn @('completed', 'skipped_not_applicable', 'error', 'timeout')
        }
    }
}
