<#
.SYNOPSIS
    Interpret current token privileges and call out exploitable ones.
#>
[CmdletBinding()]
param()

$exploitable = @{
    'SeImpersonatePrivilege'        = 'Potato family: JuicyPotato/PrintSpoofer/RoguePotato/GodPotato -> SYSTEM'
    'SeAssignPrimaryTokenPrivilege' = 'Potato family (same as SeImpersonate)'
    'SeBackupPrivilege'             = 'Read SYSTEM/SAM/SECURITY hives -> offline secretsdump'
    'SeRestorePrivilege'            = 'Write to protected registry keys -> persistence / hive injection'
    'SeTakeOwnershipPrivilege'      = 'Take ownership of files, then grant rights -> overwrite EXEs'
    'SeDebugPrivilege'              = 'OpenProcess on any process -> dump LSASS / inject SYSTEM proc'
    'SeLoadDriverPrivilege'         = 'Load arbitrary kernel driver -> BYOVD (Capcom, RTCore64, dbutil)'
    'SeTcbPrivilege'                = 'Act as part of OS -> token forging'
    'SeManageVolumePrivilege'       = 'Set ACLs on root of any volume -> write to C:\ then DLL hijack'
    'SeShutdownPrivilege'           = 'Trigger reboot - useful for racing service-recovery / patch testing'
    'SeSecurityPrivilege'           = 'Read/clear Security event log'
    'SeCreateTokenPrivilege'        = 'Create primary tokens -> SYSTEM token forging (rare, very strong)'
    'SeChangeNotifyPrivilege'       = '(bypass traverse checking - every account has this; not a privesc)'
}

# F-W-01: emit to the output stream, not the host stream. Write-Host writes
# to the Information stream, which is silently dropped by nxc/evil-winrm and
# most WinRM-based sweep transports — so an operator running this script
# over a credentialed remote sweep sees NOTHING, not even a "no hits" line.
# Everything goes through implicit emission ("string") now, which survives
# both local interactive use (shown in the console) and remoting.
$out = whoami /priv
"=== Exploitable token privileges (vs GTFOBins-equivalent list) ==="
$matched = 0
$out | ForEach-Object {
    foreach ($p in $exploitable.Keys) {
        if ($_ -match $p) {
            $matched++
            $state = if ($_ -match 'Enabled') { 'ENABLED' } else { 'disabled' }
            "[$state] $p"
            "        $($exploitable[$p])"
        }
    }
}
if ($matched -eq 0) {
    "[none] no exploitable privileges enabled on the current token"
}
