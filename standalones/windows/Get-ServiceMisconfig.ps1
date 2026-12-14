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
# F-W-05: suppress rows where the granted principal is itself already
# privileged (Administrators, Domain Admins, Enterprise Admins, SYSTEM).
# Previously every default service regkey on a vagrant-admin GOAD host
# emitted a row because vagrant is in Administrators and every default
# service grants FullControl to BUILTIN\Administrators — hundreds of
# technically-correct but non-escalation rows per host. A privesc
# primitive requires a less-privileged principal granted write — not
# an already-privileged one.
$ALREADY_PRIV_SIDS = @(
    'S-1-5-18',             # LocalSystem
    'S-1-5-32-544',         # Administrators
    'S-1-5-32-549',         # Server Operators
    'S-1-5-32-551'          # Backup Operators
)
# Well-known domain-prefix SIDs ending in these RIDs are also already-priv
$ALREADY_PRIV_RID_RE = '-(500|512|519)$'   # Admin, Domain Admins, Enterprise Admins

"=== Modifiable service registry keys (non-privileged principals only) ==="
$regHits = 0
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
    $key = $_.PSPath
    try { $acl = Get-Acl -Path $key -ErrorAction Stop } catch { return }
    foreach ($a in $acl.Access) {
        if ($a.AccessControlType -ne 'Allow') { continue }
        if ($a.RegistryRights -notmatch 'FullControl|SetValue|WriteKey') { continue }
        try { $sid = (New-Object Security.Principal.NTAccount($a.IdentityReference)).Translate([Security.Principal.SecurityIdentifier]).Value }
        catch { continue }
        if ($mySids -notcontains $sid) { continue }
        if ($ALREADY_PRIV_SIDS -contains $sid) { continue }
        if ($sid -match $ALREADY_PRIV_RID_RE) { continue }
        $regHits++
        "[+] $($_.PSChildName) granted $($a.RegistryRights) to $($a.IdentityReference)"
    }
}
if ($regHits -eq 0) { "[none] no non-privileged-principal grant on service registry keys" }

""
# F-W-02: proper DACL-only ACE parse. The previous substring match on
# 'WD|BU|AU' matched every default service's SACL ('S:(AU;FA;...;;;WD)'
# is on every default service) and emitted hundreds of false-positive
# rows per host. Now: parse the DACL (D:...) portion only, iterate ACEs,
# and emit only when a dangerous service right is granted to a principal
# an unprivileged user can be in.
#
# Dangerous service-ACE access-mask codes:
#   WP=SERVICE_CHANGE_CONFIG  DC=SERVICE_DELETE
#   WD=WRITE_DAC              WO=WRITE_OWNER
#   GA=GENERIC_ALL            FA=FILE/FULL ACCESS  SD=STANDARD_DELETE
# Low-priv-reachable principals we care about:
#   WD=World, AU=Authenticated Users, BU=Built-in Users, IU=Interactive,
#   NU=Network Users. Not SY (SYSTEM), BA (Built-in Admins), LS/NS/SO
#   (service accounts) — those are already-privileged.
$DANGEROUS_RIGHTS = @('WP','DC','WD','WO','GA','FA','SD')
$LOW_PRIV_PRINCIPALS = @('WD','AU','BU','IU','NU')

function Get-DaclAces([string]$sddl) {
    if ([string]::IsNullOrWhiteSpace($sddl)) { return @() }
    $dIdx = $sddl.IndexOf('D:')
    if ($dIdx -lt 0) { return @() }
    $dacl = $sddl.Substring($dIdx)
    $sIdx = $dacl.IndexOf('S:')
    if ($sIdx -ge 0) { $dacl = $dacl.Substring(0, $sIdx) }
    $out = @()
    foreach ($m in [regex]::Matches($dacl, '\(([^)]+)\)')) {
        $parts = $m.Groups[1].Value -split ';'
        if ($parts.Count -lt 6) { continue }
        if ($parts[0] -ne 'A' -and $parts[0] -ne 'OA') { continue }
        $out += @{ mask = $parts[2]; principal = $parts[5] }
    }
    return $out
}

"=== Service DACL (ACE parse — low-priv principal grants only) ==="
$sddlHits = 0
Get-Service | Where-Object { $_.Status -ne $null } | ForEach-Object {
    $svc = $_.Name
    $sd = (& sc.exe sdshow $svc 2>$null) -join ''
    foreach ($ace in Get-DaclAces $sd) {
        if ($LOW_PRIV_PRINCIPALS -notcontains $ace.principal) { continue }
        $granted = @()
        foreach ($r in $DANGEROUS_RIGHTS) {
            if ($ace.mask -match $r) { $granted += $r }
        }
        if ($granted.Count -eq 0) { continue }
        $sddlHits++
        "[+] $svc grants $($granted -join ',') to $($ace.principal) (mask=$($ace.mask))"
    }
}
if ($sddlHits -eq 0) {
    "[none] no service DACL grants dangerous rights to a low-privilege principal"
}
