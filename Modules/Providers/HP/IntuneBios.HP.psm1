# Direct HP BIOS discovery and preparation for Intune.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'Common\IntuneBios.Common.psm1') -ErrorAction Stop


function Get-OSDHPBIOSPackage {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)]$Model, [Parameter(Mandatory)]$TargetOS, [Parameter(Mandatory)][string]$WorkRoot, [Parameter(Mandatory)]$LogSession)
    $worker = Join-Path $PSScriptRoot 'Read-HPBIOSCatalog.ps1'
    $selected = @()
    foreach ($platform in $Model.PlatformIds) {
        Write-OSDLog $LogSession "Querying HP BIOS recommendations: $platform, $($TargetOS.Label), limit $($Config.Timeouts.CatalogSeconds)s."
        $cache = Join-Path $WorkRoot ('BIOSCatalog-' + $platform)
        $result = Invoke-OSDProcess -FilePath (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') -Arguments @(
            '-NoProfile', '-NonInteractive', '-File', $worker, '-ModuleRoot', $Config.Providers.HP.ModuleRoot,
            '-ModuleVersion', $Config.Providers.HP.ModuleVersion, '-Platform', $platform,
            '-OS', ('win' + $TargetOS.Major), '-OSVersion', $TargetOS.Release, '-CachePath', $cache,
            '-ReferenceUrl', $Config.Providers.HP.ReferenceUrl
        ) -WorkingDirectory $WorkRoot -TimeoutSeconds $Config.Timeouts.CatalogSeconds -LogSession $LogSession
        if ($result.ExitCode -ne 0) { throw "HP BIOS discovery failed for $platform. $($result.StandardError.Trim()) $($result.StandardOutput.Trim())" }
        $parsedRecords = $result.StandardOutput | ConvertFrom-Json -ErrorAction Stop
        $records = @($parsedRecords)
        if ($records.Count -eq 0) { throw "No BIOS SoftPaq was returned for platform $platform and $($TargetOS.Label)." }
        $latest = $null
        foreach ($record in $records) {
            if ([string]$record.Id -notmatch '^sp\d+$') { throw 'Invalid HP BIOS SoftPaq ID.' }
            ConvertTo-OSDVersionParts ([string]$record.Version) | Out-Null
            Assert-OSDHttpsUri ([string]$record.Url) $Config.Providers.HP.AllowedHosts | Out-Null
            $date = [DateTime]::Parse([string]$record.ReleaseDate, [Globalization.CultureInfo]::InvariantCulture)
            $candidate = [pscustomobject]@{
                OEM = 'HP'; Type = 'BIOS'; SoftPaqId = [string]$record.Id; Version = [string]$record.Version
                Url = [string]$record.Url; ReleaseDate = $date.ToString('yyyy-MM-dd')
                ExpectedSize = [long](Get-OSDProperty $record Size 0); SHA256 = [string](Get-OSDProperty $record SHA256 '')
                FirmwareFamily = if ([string](Get-OSDProperty $record Name '') -match '\(([A-Z][A-Z0-9_-]+)\)\s*$') { $Matches[1] } else { '' }
                PlatformIds = @($Model.PlatformIds)
            }
            if ($null -eq $latest -or (Compare-OSDVersion $candidate.Version $latest.Version) -gt 0) { $latest = $candidate }
            elseif ((Compare-OSDVersion $candidate.Version $latest.Version) -eq 0 -and $candidate.SoftPaqId -ne $latest.SoftPaqId) { throw 'Equal-version BIOS SoftPaqs are ambiguous; no arbitrary release-date selection will be made.' }
        }
        $selected += $latest
    }
    if (@($selected.SoftPaqId | Select-Object -Unique).Count -ne 1) { throw 'The configured platforms do not share the same BIOS SoftPaq. Split this model configuration; never share incompatible firmware.' }
    return $selected[0]
}

function Expand-OSDHPSoftPaq {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)]$Candidate, [Parameter(Mandatory)][string]$WorkRoot, [Parameter(Mandatory)]$LogSession)
    if ($Candidate.Type -ne 'BIOS') { throw 'This Intune provider builds BIOS packages only.' }
    $softpaq = Join-Path $WorkRoot ($Candidate.SoftPaqId + '.exe')
    $content = Join-Path $WorkRoot 'Content'
    Write-OSDLog $LogSession "Downloading HP $($Candidate.Type) $($Candidate.SoftPaqId), version $($Candidate.Version)."
    Invoke-OSDDownload -Uri $Candidate.Url -Destination $softpaq -AllowedHosts $Config.Providers.HP.AllowedHosts -RequestTimeoutSeconds $Config.Timeouts.HttpSeconds -TotalTimeoutSeconds $Config.Timeouts.DownloadSeconds -Attempts $Config.Timeouts.HttpAttempts -ExpectedSize $Candidate.ExpectedSize -SHA256 $Candidate.SHA256 -LogSession $LogSession | Out-Null
    Assert-OSDVendorSignature $softpaq -OEM HP
    $Candidate.SHA256 = (Get-FileHash -LiteralPath $softpaq -Algorithm SHA256).Hash
    if (Test-Path -LiteralPath $content) { throw 'SoftPaq extraction folder must be new and empty.' }
    Write-OSDLog $LogSession "Extracting $($Candidate.SoftPaqId), limit $($Config.Timeouts.ExtractionSeconds)s."
    $result = Invoke-OSDProcess -FilePath $softpaq -Arguments @('-e', '-f', $content, '-s') -WorkingDirectory $WorkRoot -TimeoutSeconds $Config.Timeouts.ExtractionSeconds -LogSession $LogSession
    # Some HP SoftPaqs return 1168 after extracting their payload.
    $biosExtractionWarning = $Candidate.Type -eq 'BIOS' -and $result.ExitCode -eq 1168
    if ($result.ExitCode -ne 0 -and -not $biosExtractionWarning) { throw "HP SoftPaq extraction failed (exit $($result.ExitCode)). $($result.StandardError)" }
    if (-not (Test-Path -LiteralPath $content -PathType Container)) { throw 'HP SoftPaq completed without creating its extraction folder.' }
    Assert-OSDNoReparsePoint $content -Recurse
    $files = @(Get-ChildItem -LiteralPath $content -File -Recurse -Force -ErrorAction Stop)
    # A successful native return code is not proof of usable firmware content.
    # Apply the same payload checks to normal extraction and HP's 1168 case.
    if ($Candidate.Type -eq 'BIOS') {
        $payloads = @($files | Where-Object { $_.Extension -eq '.bin' -and $_.Length -gt 0 })
        $updaters = @($files | Where-Object { $_.Name -in @('HpFirmwareUpdRec64.exe', 'HPBIOSUPDREC64.exe') -and $_.Length -gt 0 })
        if ($payloads.Count -eq 0 -or $updaters.Count -eq 0) {
            throw "HP BIOS extraction returned $($result.ExitCode) without a nonempty BIOS payload and supported x64 updater."
        }
        foreach ($updater in $updaters) { Assert-OSDVendorSignature $updater.FullName -OEM HP }
        if ($biosExtractionWarning) { Write-OSDLog $LogSession 'HP BIOS extraction returned 1168; nonempty BIOS payload and HP-signed x64 updater validated. Continuing with content integrity checks.' Warning }
    }
    return $content
}

Export-ModuleMember -Function Get-OSDHPBIOSPackage, Expand-OSDHPSoftPaq
