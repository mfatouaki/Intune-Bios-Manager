# Direct Dell BIOS discovery and preparation for Intune.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'Common\IntuneBios.Common.psm1') -ErrorAction Stop


function Get-OSDDellDownloadUrl {
    param([Parameter(Mandatory)][Xml.XmlElement]$Root, [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Settings)
    # Catalog paths are relative. Do not turn arbitrary catalog URLs into trusted
    # downloads or follow references to inventory tools unrelated to our model.
    if ($Path -match '^[\\/]|[\x00-\x20:?#]|(^|[\\/])\.\.?([\\/]|$)') { throw 'Unsafe Dell catalog download path.' }
    $base = $Root.GetAttribute('baseLocation')
    if ($base -notin $Settings.AllowedHosts) { throw 'Dell catalog baseLocation is not an authorized download host.' }
    $url = 'https://' + $base + '/' + $Path.Replace('\', '/')
    Assert-OSDHttpsUri $url $Settings.AllowedHosts | Out-Null
    return $url
}

function Read-OSDDellCatalog {
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string]$Directory,
        [string]$SHA256 = '', [long]$Size = 0, [Parameter(Mandatory)]$LogSession)
    $cab = Join-Path $Directory 'Catalog.cab'
    Invoke-OSDDownload -Uri $Uri -Destination $cab -AllowedHosts $Config.Providers.Dell.AllowedHosts -RequestTimeoutSeconds $Config.Timeouts.HttpSeconds -TotalTimeoutSeconds $Config.Timeouts.CatalogSeconds -Attempts $Config.Timeouts.HttpAttempts -SHA256 $SHA256 -ExpectedSize $Size -LogSession $LogSession | Out-Null
    $result = Invoke-OSDProcess -FilePath (Join-Path $env:WINDIR 'System32\expand.exe') -Arguments @($cab, '-F:*.xml', $Directory, '-R') -TimeoutSeconds $Config.Timeouts.ExtractionSeconds -LogSession $LogSession
    $xmlFiles = @(Get-ChildItem -LiteralPath $Directory -File -Filter '*.xml' -ErrorAction Stop)
    if ($result.ExitCode -ne 0 -or $xmlFiles.Count -ne 1) { throw 'Dell catalog extraction did not produce one unambiguous XML document.' }
    Assert-OSDNoReparsePoint $Directory -Recurse
    $doc = Read-OSDSafeXml $xmlFiles[0].FullName
    Write-OSDLog $LogSession "Dell catalog retrieved: $Uri; published version=$($doc.DocumentElement.GetAttribute('version'))."
    return ,$doc
}

function Get-OSDDellCatalogs {
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$WorkRoot, [Parameter(Mandatory)]$LogSession)
    $index = Read-OSDDellCatalog $Config $Config.Providers.Dell.BIOSIndexUrl (Join-Path $WorkRoot 'DellBIOSIndex') -LogSession $LogSession
    [pscustomobject]@{ BIOSIndex=$index }
}

function New-OSDDellCandidate {
    param([Parameter(Mandatory)][Xml.XmlDocument]$Catalog, [Parameter(Mandatory)][Xml.XmlElement]$Node,
        [Parameter(Mandatory)]$Config, [Parameter(Mandatory)]$Model, [ValidateSet('BIOS')][string]$Type)
    $version = $Node.GetAttribute('vendorVersion')
    if ($Type -eq 'BIOS' -and $version -notmatch '^\d+(\.\d+){1,3}$') { throw 'Dell BIOS version must be numeric; legacy Axx BIOS releases are not supported by this adapter.' }
    ConvertTo-OSDVersionParts $version | Out-Null
    $id = $Node.GetAttribute('releaseID')
    if ($id -notmatch '^[A-Za-z0-9]{5}$') { throw 'Dell releaseID is missing or invalid.' }
    $url = Get-OSDDellDownloadUrl $Catalog.DocumentElement $Node.GetAttribute('path') $Config.Providers.Dell
    $hashNode = $Node.SelectSingleNode("*[local-name()='Cryptography']/*[local-name()='Hash'][@algorithm='SHA256']")
    $hash = if ($null -ne $hashNode) { $hashNode.InnerText.Trim() } else { '' }
    if ($hash -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Dell package SHA-256 is missing; no unsigned or unchecked CAB fallback is used.' }
    $format = if ($Type -eq 'BIOS') { 'exe' } else { $Node.GetAttribute('format').ToLowerInvariant() }
    if ($format -notin @('cab','exe') -or [IO.Path]::GetExtension(([Uri]$url).AbsolutePath) -ine ('.' + $format)) { throw 'Dell package format is not supported or conflicts with its URL.' }
    $size = 0L
    if (-not [long]::TryParse($Node.GetAttribute('size'), [ref]$size) -or $size -le 0) { throw 'Dell package size is missing or invalid.' }
    $date = [DateTime]::Parse($Node.GetAttribute('dateTime'), [Globalization.CultureInfo]::InvariantCulture)
    [pscustomobject]@{OEM='Dell';Type=$Type;SoftPaqId=$id;Version=$version;Url=$url;ReleaseDate=$date.ToString('yyyy-MM-dd');ExpectedSize=$size;SHA256=$hash;Format=$format;PlatformIds=@($Model.PlatformIds)}
}

function Select-OSDDellLatestCandidate {
    param([Parameter(Mandatory)][object[]]$Candidates)
    if ($Candidates.Count -eq 0) { throw 'No applicable Dell package was found for the configured system IDs and OS.' }
    $latest = $null; $ties = @()
    foreach ($candidate in $Candidates) {
        $comparison = if ($null -eq $latest) { 1 } else { Compare-OSDVersion $candidate.Version $latest.Version }
        if ($comparison -gt 0) { $latest=$candidate; $ties=@($candidate) }
        elseif ($comparison -eq 0) { $ties += $candidate }
    }
    if (@($ties.Url | Select-Object -Unique).Count -ne 1) { throw 'Equal-version Dell packages are ambiguous; no choice by download date is made.' }
    return $latest
}

function Get-OSDDellBIOSPackage {
    param([Parameter(Mandatory)][Xml.XmlDocument]$Index, [Parameter(Mandatory)]$Config, [Parameter(Mandatory)]$Model, [Parameter(Mandatory)][string]$WorkRoot, [Parameter(Mandatory)]$LogSession)
    if ($Model.OEM -ne 'Dell' -or $Index.DocumentElement.LocalName -ne 'ManifestIndex') { throw 'Dell BIOS requires a Dell model and the current per-platform catalog index.' }
    $selected = @()
    foreach ($platform in $Model.PlatformIds) {
        $groups = @($Index.SelectNodes("/*[local-name()='ManifestIndex']/*[local-name()='GroupManifest']") | Where-Object {
            @($_.SelectNodes("*[local-name()='SupportedSystems']/*[local-name()='Brand']/*[local-name()='Model'][@systemIDType='BIOS']") | Where-Object { $_.GetAttribute('systemID') -ieq $platform }).Count -gt 0
        })
        if ($groups.Count -ne 1) { throw "Dell BIOS index does not uniquely identify configured SystemID $platform." }
        $latestID = $groups[0].GetAttribute('latest')
        $slices = @($groups[0].SelectNodes("*[local-name()='ManifestInformation']") | Where-Object { $_.GetAttribute('id') -eq $latestID })
        if (-not $latestID -or $slices.Count -ne 1) { throw 'Dell index does not identify one latest platform manifest.' }
        $slice = $slices[0]
        $hash = $slice.SelectSingleNode("*[local-name()='Cryptography']/*[local-name()='Hash'][@algorithm='SHA256']")
        if ($null -eq $hash -or $hash.InnerText.Trim() -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Dell platform catalog SHA-256 is missing.' }
        $url = Get-OSDDellDownloadUrl $Index.DocumentElement $slice.GetAttribute('path') $Config.Providers.Dell
        $doc = Read-OSDDellCatalog $Config $url (Join-Path $WorkRoot ('DellBIOS-'+$platform)) -SHA256 $hash.InnerText.Trim() -Size ([long]$slice.GetAttribute('size')) -LogSession $LogSession
        if ($doc.DocumentElement.LocalName -ne 'Manifest') { throw 'Unknown Dell BIOS platform catalog schema.' }
        $candidates = @()
        foreach ($node in $doc.SelectNodes("/*[local-name()='Manifest']/*[local-name()='SoftwareComponent']")) {
            $component = $node.SelectSingleNode("*[local-name()='ComponentType']")
            $systems = @($node.SelectNodes("*[local-name()='SupportedSystems']/*[local-name()='Brand']/*[local-name()='Model']") | ForEach-Object { $_.GetAttribute('systemID').ToUpperInvariant() })
            if ($null -ne $component -and $component.GetAttribute('value') -eq 'BIOS' -and $systems -contains $platform) { $candidates += New-OSDDellCandidate $doc $node $Config $Model BIOS }
        }
        $selected += Select-OSDDellLatestCandidate $candidates
    }
    if (@($selected.Url | Select-Object -Unique).Count -ne 1) { throw 'Dell system IDs do not share the same BIOS. Split this model configuration.' }
    return $selected[0]
}

function Expand-OSDDellPackage {
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)]$Candidate, [Parameter(Mandatory)][string]$WorkRoot, [Parameter(Mandatory)]$LogSession)
    if ($Candidate.OEM -ne 'Dell' -or $Candidate.Type -ne 'BIOS' -or $Candidate.Format -ne 'exe' -or $Candidate.SHA256 -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Invalid Dell candidate.' }
    $package = Join-Path $WorkRoot ('Download.'+$Candidate.Format)
    Invoke-OSDDownload -Uri $Candidate.Url -Destination $package -AllowedHosts $Config.Providers.Dell.AllowedHosts -RequestTimeoutSeconds $Config.Timeouts.HttpSeconds -TotalTimeoutSeconds $Config.Timeouts.DownloadSeconds -Attempts $Config.Timeouts.HttpAttempts -ExpectedSize $Candidate.ExpectedSize -SHA256 $Candidate.SHA256 -LogSession $LogSession | Out-Null
    if ($Candidate.Format -eq 'exe') { Assert-OSDVendorSignature $package -OEM Dell }
    $content = Join-Path $WorkRoot 'Content'
    if (Test-Path -LiteralPath $content) { throw 'Dell package extraction requires a new directory.' }
    New-Item -Path $content -ItemType Directory -ErrorAction Stop | Out-Null
    # Store the original signed BIOS updater; never execute it on the build server.
    Copy-Item -LiteralPath $package -Destination (Join-Path $content 'DellBIOS.exe') -ErrorAction Stop
    return $content
}

Export-ModuleMember -Function Get-OSDDellDownloadUrl, Read-OSDDellCatalog, Get-OSDDellCatalogs, New-OSDDellCandidate, Select-OSDDellLatestCandidate, Get-OSDDellBIOSPackage, Expand-OSDDellPackage
