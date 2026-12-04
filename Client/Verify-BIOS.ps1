[CmdletBinding()]
param([Parameter(Mandatory)][string]$StatePath)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'IntuneBios.HPBIOS.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'IntuneBios.DellBIOS.psm1') -Force
$expectedRoot = [IO.Path]::GetFullPath((Join-Path $env:ProgramData 'IntuneBiosManager\State')).TrimEnd('\') + '\'
if (-not [IO.Path]::GetFullPath($StatePath).StartsWith($expectedRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'State must belong to IntuneBiosManager.' }
$state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
if ($state.Phase -eq 'Checking') { return }
try {
    if ($state.OEM -eq 'HP') {
        Confirm-OSDHPBIOSApplied -ExpectedVersion $state.TargetVersion -ExpectedPlatformIds $state.PlatformIds -ResumeBitLocker:([bool]$state.SuspendedByUs) | Out-Null
    } elseif ($state.OEM -eq 'Dell') {
        Confirm-OSDDellBIOSApplied -ExpectedVersion $state.TargetVersion -ExpectedPlatformIds $state.PlatformIds -ResumeBitLocker:([bool]$state.SuspendedByUs) | Out-Null
    } else { throw 'Unsupported manufacturer in state.' }
    $state.Phase = 'Verified'; $state.LastError = $null
    $state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $StatePath -Encoding UTF8
    $taskName = 'IntuneBiosManager-Verify-' + $state.OEM + '-' + (@($state.PlatformIds) -join '-')
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Output 'BIOS version verified; owned BitLocker suspension resumed.'
} catch {
    $state.LastError = $_.Exception.Message
    $state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $StatePath -Encoding UTF8
    throw
}
