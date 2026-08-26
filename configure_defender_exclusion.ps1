param(
    [Parameter(Mandatory = $true)]
    [string]$TargetPath
)

# capemon.dll (bundled in analyzer.zip) performs legitimate API hooking/DLL
# injection for dynamic malware analysis. Real-time AV heuristics reliably
# flag that shape of tooling and quarantine it on extraction, which silently
# breaks real hooking. This exclusion is required on any machine used as a
# disposable analysis sandbox for this project.

try {
    Add-MpPreference -ExclusionProcess $TargetPath -ErrorAction Stop
    Write-Host "[+] Windows Defender exclusion added for $TargetPath"
} catch {
    Write-Host "[!] WARNING: Could not add Windows Defender exclusion: $($_.Exception.Message)"
}

try {
    if ((Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected) {
        Write-Host "[!] WARNING: Tamper Protection is ON. Windows Defender silently ignores"
        Write-Host "    exclusions added via PowerShell/scripts while Tamper Protection is"
        Write-Host "    enabled - the line above may report success but capemon.dll will"
        Write-Host "    still be deleted on extraction. Add the exclusion manually instead:"
        Write-Host "    Windows Security > Virus & threat protection > Manage settings >"
        Write-Host "    Exclusions > Add or remove exclusions > Add a folder >"
        Write-Host "    $(Split-Path -Path $TargetPath -Parent)"
    }
} catch {
    # Get-MpComputerStatus can fail without elevation/on non-Defender AV setups; not fatal.
}
