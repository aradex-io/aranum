<#
.SYNOPSIS
    Identify directories in $env:Path that the current user can write to.
.DESCRIPTION
    Combined with a service or app that lacks an absolute path / loads DLLs
    by name, writable PATH dirs are a DLL planting / command hijack vector.
#>
[CmdletBinding()]
param()

# F-W-01-d: emit to Output stream. Previously Write-Host meant a sweep
# over WinRM saw zero PATH entries — no WRITABLE hits, no not-writable
# rows, just silence.
"=== Writable PATH directories ==="
$writable = 0
$total = 0
foreach ($d in ($env:Path -split ';')) {
    if (-not $d) { continue }
    if (-not (Test-Path $d)) { continue }
    $total++
    try {
        $tmp = Join-Path $d (".write_test_" + [Guid]::NewGuid().ToString())
        [IO.File]::WriteAllText($tmp, 'x')
        Remove-Item $tmp -Force
        $writable++
        "[+] WRITABLE: $d"
    } catch {
        "[-] $d"
    }
}
"--- summary: $writable writable of $total tested PATH entries ---"
