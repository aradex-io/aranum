<#
.SYNOPSIS
    Enumerate all scheduled tasks with run-as, action, and trigger info.
    Flags tasks running as SYSTEM / Administrators / NETWORK SERVICE whose
    action invokes a writable script or executable.
#>
[CmdletBinding()]
param()

# F-W-01: emit to the output stream, not the host stream. Write-Host writes
# to the Information stream, which is silently dropped by nxc / evil-winrm
# and most WinRM-based sweep transports — so a credentialed remote sweep
# sees ZERO rows regardless of what the enumeration found. Everything goes
# through implicit emission now, which survives both local interactive use
# (shown in the console) and remoting.
$ident = [Security.Principal.WindowsIdentity]::GetCurrent()
"=== Scheduled tasks running as privileged principals ==="
$hits = 0

function Test-CanWriteFile($p) {
    if (-not $p -or -not (Test-Path $p)) { return $false }
    try { $acl = Get-Acl $p } catch { return $false }
    foreach ($a in $acl.Access) {
        if ($a.AccessControlType -ne 'Allow') { continue }
        if ($a.FileSystemRights -notmatch 'Modify|FullControl|Write') { continue }
        try {
            $sid = (New-Object Security.Principal.NTAccount($a.IdentityReference)).Translate([Security.Principal.SecurityIdentifier]).Value
        } catch { continue }
        if ($sid -eq $ident.User.Value) { return $true }
        if ($ident.Groups.Value -contains $sid) { return $true }
    }
    return $false
}

Get-ScheduledTask | ForEach-Object {
    $task = $_
    if ($task.State -eq 'Disabled') { return }
    $principal = $task.Principal.UserId
    $logon = $task.Principal.LogonType
    $highest = $task.Principal.RunLevel
    foreach ($act in $task.Actions) {
        $exe = $act.Execute
        $taskArgs = $act.Arguments   # not $args: that is the automatic unbound-args array
        $writable = $false
        if ($exe) {
            # Expand env vars
            $exeExp = [Environment]::ExpandEnvironmentVariables($exe.Trim('"'))
            $writable = Test-CanWriteFile $exeExp
        }
        $obj = [pscustomobject]@{
            Task     = $task.TaskPath + $task.TaskName
            RunAs    = $principal
            Logon    = $logon
            RunLevel = $highest
            Execute  = $exe
            Args     = $taskArgs
            Writable = $writable
        }
        if ($principal -match 'SYSTEM|Administrators|NETWORK SERVICE' -and $writable) {
            $hits++
            "[+] WRITABLE+PRIVILEGED: $($obj | Out-String)"
        } elseif ($principal -match 'SYSTEM|Administrators|NETWORK SERVICE') {
            $hits++
            "[*] PRIVILEGED: $($obj | Out-String)"
        } else {
            $obj | Format-List | Out-String
        }
    }
}
if ($hits -eq 0) {
    "[none] no privileged scheduled tasks surfaced"
}
