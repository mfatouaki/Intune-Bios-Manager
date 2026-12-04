# Dell BIOS installation adapter for Intune.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'IntuneBios.Client.psm1') -ErrorAction Stop

function Get-OSDDellBIOSPolicy {
    param([string]$Path)
    if (-not $Path) { $Path = Join-Path $PSScriptRoot 'DellBIOSPolicy.json' }
    $policy = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -ErrorAction Stop
    if ($policy.SchemaVersion -ne 1 -or $policy.FileName -cne 'DellBIOS.exe' -or
        @($policy.Arguments).Count -ne 1 -or $policy.Arguments[0] -cne '/s' -or
        @($policy.SuccessCodes).Count -eq 0 -or @($policy.SuccessCodes | Where-Object { $_ -notin @(0,2) }).Count -gt 0 -or
        $policy.MinimumBatteryPercent -lt 0 -or $policy.MinimumBatteryPercent -gt 100 -or
        $policy.BitLockerSuspendReboots -notin @(1,2,3) -or $policy.UpdaterTimeoutSeconds -lt 60 -or $policy.UpdaterTimeoutSeconds -gt 3600) { throw 'Invalid Dell BIOS policy: only a silent update without force/downgrade/automatic reboot is supported.' }
    return $policy
}

function Assert-OSDDellFullWindows {
    if (-not [Environment]::Is64BitProcess -or (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\MiniNT')) { throw 'Dell BIOS updates require x64 full Windows in full Windows.' }
}

function Assert-OSDDellBIOSSignature {
    param([Parameter(Mandatory)][string]$Path)
    $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)O="?Dell (?:Inc\.?|Technologies Inc\.?)"?(?:,|$)') { throw "Dell BIOS signature is not trusted: $($signature.Status). Do not bypass certificate validation." }
}

function Assert-OSDDellPower {
    param([int]$MinimumBatteryPercent)
    if (-not ('OSDDellNativePower' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class OSDDellNativePower {
    [StructLayout(LayoutKind.Sequential)] public struct Status {
        public byte ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag;
        public uint BatteryLifeTime, BatteryFullLifeTime;
    }
    [DllImport("kernel32.dll")] public static extern bool GetSystemPowerStatus(out Status value);
}
'@
    }
    $power = New-Object OSDDellNativePower+Status
    if (-not [OSDDellNativePower]::GetSystemPowerStatus([ref]$power) -or $power.ACLineStatus -ne 1) { throw 'Connect AC power before updating the Dell BIOS.' }
    if (($power.BatteryFlag -band 128) -eq 0 -and ($power.BatteryLifePercent -eq 255 -or $power.BatteryLifePercent -lt $MinimumBatteryPercent)) { throw "Dell BIOS requires at least $MinimumBatteryPercent percent battery charge." }
}

function Invoke-OSDDellVolumeMethod {
    param([Parameter(Mandatory)]$Volume, [Parameter(Mandatory)][string]$Method, [hashtable]$Arguments)
    $params = @{InputObject=$Volume;MethodName=$Method;OperationTimeoutSec=20;ErrorAction='Stop'}
    if ($null -ne $Arguments) { $params.Arguments=$Arguments }
    Invoke-CimMethod @params
}

function Get-OSDDellBitLockerState {
    try {
        $volumes = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'" -OperationTimeoutSec 20 -ErrorAction Stop)
    } catch {
        if ($_.Exception -is [Microsoft.Management.Infrastructure.CimException] -and $_.Exception.NativeErrorCode.ToString() -in @('InvalidNamespace','InvalidClass')) { return [pscustomobject]@{State='NotAvailable';Volume=$null} }
        throw
    }
    if ($volumes.Count -ne 1) { throw 'Dell system-drive BitLocker state is not uniquely available.' }
    $status = Invoke-OSDDellVolumeMethod $volumes[0] GetProtectionStatus
    if ([uint32]$status.ReturnValue -ne 0 -or $status.ProtectionStatus -notin @(0,1)) { throw 'BitLocker protection state is unknown.' }
    [pscustomobject]@{State=if ($status.ProtectionStatus -eq 1) {'On'} else {'Off'};Volume=$volumes[0]}
}

function Suspend-OSDDellBitLocker {
    param([int]$Reboots)
    $state = Get-OSDDellBitLockerState
    if ($state.State -ne 'On') { return $false }
    $result = Invoke-OSDDellVolumeMethod $state.Volume DisableKeyProtectors @{DisableCount=[uint32]$Reboots}
    if ([uint32]$result.ReturnValue -ne 0 -or (Get-OSDDellBitLockerState).State -ne 'Off') { throw 'BitLocker suspension was not confirmed; Dell firmware was not launched.' }
    return $true
}

function Get-OSDDellBIOSPlan {
    param([Parameter(Mandatory)][string]$ContentPath, [Parameter(Mandatory)]$Policy, [string]$ExpectedVersion, [string[]]$ExpectedPlatformIds)
    Assert-OSDDellFullWindows
    $hardware = Get-OSDClientHardware
    if ($hardware.OEM -ne 'Dell') { throw 'This BIOS adapter is restricted to Dell hardware.' }
    $root = Assert-OSDClientLocalPath $ContentPath -Recurse
    $manifest = Read-OSDClientManifest $root -Type BIOS -Hardware $hardware
    if ($manifest.OEM -ne 'Dell' -or $ExpectedVersion -and (ConvertTo-OSDBIOSVersion $ExpectedVersion) -ne (ConvertTo-OSDBIOSVersion $manifest.Version)) { throw 'Selected Dell BIOS metadata conflicts with its downloaded manifest.' }
    if ($ExpectedPlatformIds -and @($ExpectedPlatformIds | Where-Object { $manifest.PlatformIds -contains $_ }).Count -eq 0) { throw 'Selected Dell system IDs conflict with the manifest.' }
    $utility = Join-Path $root $Policy.FileName
    if (-not (Test-Path -LiteralPath $utility -PathType Leaf) -or (Get-Item -LiteralPath $utility).Length -eq 0) { throw 'The original Dell BIOS updater is missing or empty.' }
    Assert-OSDDellBIOSSignature $utility
    [pscustomobject]@{ShouldUpdate=(ConvertTo-OSDBIOSVersion $manifest.Version) -gt (ConvertTo-OSDBIOSVersion $hardware.BIOSVersion);CurrentVersion=$hardware.BIOSVersion;TargetVersion=$manifest.Version;PlatformIds=@($manifest.PlatformIds);ContentPath=$root}
}

function Invoke-OSDDellBIOSUpdate {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)]$Policy, [scriptblock]$Logger, [scriptblock]$OnSuspension, [string]$Password)
    if (-not $Plan.ShouldUpdate) { return [pscustomobject]@{Staged=$false;NoChange=$true;SuspendedByUs=$false;ExitCode=0} }
    Assert-OSDDellFullWindows
    Assert-OSDDellPower $Policy.MinimumBatteryPercent
    Get-OSDDellBitLockerState | Out-Null
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Stage Dell BIOS $($Plan.TargetVersion) without automatic reboot")) { return [pscustomobject]@{Staged=$false;NoChange=$false;SuspendedByUs=$false;ExitCode=0} }
    Assert-OSDClientAdministrator
    $parent = Join-Path $env:WINDIR 'Temp\IntuneBiosManager\DellBIOS'
    New-Item -Path $parent -ItemType Directory -Force | Out-Null
    Assert-OSDClientLocalPath $parent | Out-Null
    $lock = [IO.File]::Open((Join-Path $parent 'DellBIOSUpdate.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try {
        $work = Join-Path $parent ([guid]::NewGuid().ToString('N'))
        New-Item -Path $work -ItemType Directory | Out-Null
        Get-ChildItem -LiteralPath $Plan.ContentPath -Force | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $work -Recurse -ErrorAction Stop }
        $manifest = Read-OSDClientManifest $work -Type BIOS
        if ($manifest.OEM -ne 'Dell' -or $manifest.Version -ne $Plan.TargetVersion) { throw 'Dell working-copy identity changed before launch.' }
        $utility = Join-Path $work $Policy.FileName
        Assert-OSDDellBIOSSignature $utility
        Assert-OSDDellPower $Policy.MinimumBatteryPercent
        $suspended = Suspend-OSDDellBitLocker $Policy.BitLockerSuspendReboots
        # Persist Intune installer ownership before firmware starts.
        if ($null -ne $OnSuspension) { & $OnSuspension $suspended }
        if ($null -ne $Logger) { & $Logger "Dell updater staged in $work. BitLocker suspended by us=$suspended." 1 }
        $arguments = @($Policy.Arguments)
        if ($Password) { $arguments += ('/p=' + $Password) }
        # Dell requires a transient command-line password; never log arguments/output.
        $result = Invoke-OSDClientProcess -FilePath $utility -Arguments $arguments -WorkingDirectory $work -TimeoutSeconds $Policy.UpdaterTimeoutSeconds
        if ($result.ExitCode -notin @($Policy.SuccessCodes)) { throw "Dell updater failed (exit $($result.ExitCode)). Inspect $work. No restart is authorized." }
        [pscustomobject]@{Staged=$true;NoChange=$false;SuspendedByUs=$suspended;ExitCode=$result.ExitCode;WorkDirectory=$work}
    } finally { $lock.Dispose() }
}

function Confirm-OSDDellBIOSApplied {
    param([Parameter(Mandatory)][string]$ExpectedVersion, [Parameter(Mandatory)][string[]]$ExpectedPlatformIds, [switch]$ResumeBitLocker)
    Assert-OSDDellFullWindows
    $hardware = Get-OSDClientHardware
    if ($hardware.OEM -ne 'Dell' -or @($hardware.PlatformIds | Where-Object { $ExpectedPlatformIds -contains $_ }).Count -eq 0 -or
        (ConvertTo-OSDBIOSVersion $hardware.BIOSVersion) -lt (ConvertTo-OSDBIOSVersion $ExpectedVersion)) { throw 'Installed Dell BIOS version/platform was not verified.' }
    if ($ResumeBitLocker) {
        $state = Get-OSDDellBitLockerState
        if ($state.State -ne 'On') {
            if ($state.State -ne 'Off' -or $null -eq $state.Volume) { throw 'BitLocker cannot be resumed from an unknown state.' }
            $result = Invoke-OSDDellVolumeMethod $state.Volume EnableKeyProtectors
            if ([uint32]$result.ReturnValue -ne 0 -or (Get-OSDDellBitLockerState).State -ne 'On') { throw 'Dell BIOS is verified, but BitLocker resumption was not confirmed.' }
        }
    }
    return $hardware
}

Export-ModuleMember -Function Get-OSDDellBIOSPolicy, Get-OSDDellBIOSPlan, Invoke-OSDDellBIOSUpdate, Confirm-OSDDellBIOSApplied

