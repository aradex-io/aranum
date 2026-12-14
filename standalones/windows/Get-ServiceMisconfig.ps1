<#
.SYNOPSIS
    Identify services the current user can modify (privesc to service account).
.DESCRIPTION
    Three classes:
      1. Service DACL allows SERVICE_CHANGE_CONFIG / SERVICE_ALL_ACCESS  -> sc.exe config <svc> binPath=...
      2. Service binary permissions allow Modify/Write                  -> overwrite binary
      3. Service registry key permissions allow FullControl/Write       -> set ImagePath
#>
[CmdletBinding()]
param([switch]$LibraryOnly)

function Get-CurrentSids {
    $ident = [Security.Principal.WindowsIdentity]::GetCurrent()
    $sids = @($ident.User.Value)
    $ident.Groups | ForEach-Object { $sids += $_.Value }
    return $sids
}
$mySids = Get-CurrentSids
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name

function Test-CanWrite($path) {
    if (-not (Test-Path $path)) { return $false }
    try { $acl = Get-Acl $path } catch { return $false }
    foreach ($a in $acl.Access) {
        if ($a.AccessControlType -ne 'Allow') { continue }
        if ($a.FileSystemRights -notmatch 'Modify|FullControl|Write') { continue }
        try { $sid = (New-Object Security.Principal.NTAccount($a.IdentityReference)).Translate([Security.Principal.SecurityIdentifier]).Value }
        catch { continue }
        if ($mySids -contains $sid) { return @($true, $a.IdentityReference.Value) }
    }
    return @($false, $null)
}

function Get-ServiceExecutablePath([string]$CommandLine) {
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $expanded = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($expanded -match '^"([^"]+)"') { return $Matches[1] }
    if ($expanded -match '^(.+?\.(?:exe|com|bat|cmd))(?=\s|$)') { return $Matches[1] }
    return ($expanded -split '\s+', 2)[0]
}

if ($LibraryOnly) { return }

# F-W-01-c: emit to Output stream so output survives WinRM remoting. The
# three sections previously used Write-Host (Information stream), which
# nxc / evil-winrm drop silently — a sweep against a box with modifiable
# service binaries, SetValue service keys, OR broad SDDL principals got
# zero findings in the operator log.

"=== Modifiable service binaries ==="
$binHits = 0
Get-CimInstance Win32_Service | ForEach-Object {
    $exe = Get-ServiceExecutablePath $_.PathName
    if ($exe -and (Test-Path $exe)) {
        $r = Test-CanWrite $exe
        if ($r[0]) {
            $binHits++
            "[+] $($_.Name) | binary=$exe | granted-to=$($r[1]) | runas=$($_.StartName)"
        }
    }
}
if ($binHits -eq 0) { "[none] no modifiable service binaries found" }

""
"=== Modifiable service registry keys ==="
$regHits = 0
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
    $key = $_.PSPath
    try { $acl = Get-Acl -Path $key -ErrorAction Stop } catch { return }
    foreach ($a in $acl.Access) {
        if ($a.AccessControlType -ne 'Allow') { continue }
        if ($a.RegistryRights -notmatch 'FullControl|SetValue|WriteKey') { continue }
        try { $sid = (New-Object Security.Principal.NTAccount($a.IdentityReference)).Translate([Security.Principal.SecurityIdentifier]).Value }
        catch { continue }
        if ($mySids -contains $sid) {
            $regHits++
            "[+] $($_.PSChildName) granted $($a.RegistryRights) to $($a.IdentityReference)"
        }
    }
}
if ($regHits -eq 0) { "[none] no modifiable service registry keys found" }

""
"=== Service DACL (sc.exe sdshow) - non-builtin services ==="
$sddlHits = 0
Get-Service | Where-Object { $_.Status -ne $null } | ForEach-Object {
    $name = $_.Name
    $sd = & sc.exe sdshow $name 2>$null
    if ($sd -match 'WD' -or $sd -match 'BU' -or $sd -match 'AU') {
        # Crude flag - WD=World, BU=Built-in Users, AU=Authenticated Users in SDDL
        $sddlHits++
        "[?] $name SDDL contains broad principal: $sd"
    }
}
if ($sddlHits -eq 0) { "[none] no non-builtin services with broad-principal SDDL found" }
