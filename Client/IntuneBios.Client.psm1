# Intune BIOS hardware, integrity and process helpers.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'


function Get-OSDClientProperty {
    param([AllowNull()]$Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $Default
}

function ConvertTo-OSDBIOSVersion {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Value)
    $text = $Value.Trim().TrimEnd('.') -replace '^(?i:[A-Z][A-Z0-9_-]*\s+Ver\.?\s*)', ''
    if ($text -match '^(?i:F)\.(\d+)$') { return [version]("0.$($Matches[1]).0.0") }
    if ($text -notmatch '^\d+(?:\.\d+){1,3}$') { throw "Unknown BIOS version format '$Value'. No downgrade or update will be guessed." }
    $parts = @($text.Split('.'))
    while ($parts.Count -lt 4) { $parts += '0' }
    return [version]($parts -join '.')
}

function Get-OSDClientHardware {
    [CmdletBinding()]
    param()
    $system = Get-CimInstance -ClassName Win32_ComputerSystem -OperationTimeoutSec 20 -ErrorAction Stop
    $boards = @(Get-CimInstance -ClassName Win32_BaseBoard -OperationTimeoutSec 20 -ErrorAction Stop)
    $bios = Get-CimInstance -ClassName Win32_BIOS -OperationTimeoutSec 20 -ErrorAction Stop
    $oem = switch -Regex ([string]$system.Manufacturer) {
        '^(?i:HP|HP Inc\.?|Hewlett-Packard|Hewlett-Packard Company)$' { 'HP'; break }
        '^(?i:Dell|Dell Inc\.?|Dell Computer Corporation)$' { 'Dell'; break }
        default { ([string]$system.Manufacturer).Trim() }
    }
    $ids = if ($oem -eq 'Dell') { @(Get-OSDDellPlatformId) } else { @($boards | ForEach-Object { ([string]$_.Product).Trim().ToUpperInvariant() } | Select-Object -Unique) }
    [pscustomobject]@{ OEM = $oem; Model = [string]$system.Model; PlatformIds = $ids; BIOSVersion = [string]$bios.SMBIOSBIOSVersion }
}

function Get-OSDDellPlatformId {
    # Dell catalog systemID is SystemSKU, not motherboard Product or service tag.
    $system = Get-CimInstance -ClassName Win32_ComputerSystem -OperationTimeoutSec 20 -ErrorAction Stop
    $sku = ([string](Get-OSDClientProperty $system SystemSKUNumber '')).Trim().ToUpperInvariant()
    if ($sku -notmatch '^[A-F0-9]{4}$') { throw 'A unique Dell four-digit SystemSKU could not be read.' }
    return $sku
}

function Get-OSDHPPlatformId {
    # HP catalog platform IDs are Win32_BaseBoard.Product, NOT SystemSKUNumber.
    $boards = @(Get-CimInstance -ClassName Win32_BaseBoard -OperationTimeoutSec 20 -ErrorAction Stop)
    $ids = @($boards | ForEach-Object { ([string]$_.Product).Trim().ToUpperInvariant() } | Select-Object -Unique)
    if ($ids.Count -ne 1 -or $ids[0] -notmatch '^[A-F0-9]{4}$') { throw 'A unique HP platform ID could not be read. Model-only matching will not be guessed.' }
    return $ids[0]
}

function Assert-OSDClientLocalPath {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [switch]$Recurse)
    if ($Path -notmatch '^[A-Za-z]:[\\/]' -or $Path -match '[\x00-\x1f]') { throw 'Package content must be downloaded to a local absolute path.' }
    $full = [IO.Path]::GetFullPath($Path)
    if ($full.Length -gt 3) { $full = $full.TrimEnd('\') }
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    $current = $item
    while ($null -ne $current) {
        if (($current.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Package path contains a reparse point: '$($current.FullName)'." }
        $current = if ($current -is [IO.DirectoryInfo]) { $current.Parent } else { $current.Directory }
    }
    if ($Recurse -and $item.PSIsContainer) {
        $queue = New-Object 'System.Collections.Generic.Queue[string]'; $queue.Enqueue($full)
        while ($queue.Count -gt 0) {
            foreach ($entry in @(Get-ChildItem -LiteralPath $queue.Dequeue() -Force -ErrorAction Stop)) {
                if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Package content contains a reparse point: '$($entry.FullName)'." }
                if ($entry.PSIsContainer) { $queue.Enqueue($entry.FullName) }
            }
        }
    }
    return $full
}

function Read-OSDClientManifest {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ContentPath, [ValidateSet('BIOS')][string]$Type, [switch]$AllowLegacy, $Hardware)
    $root = Assert-OSDClientLocalPath $ContentPath -Recurse
    if ($root.Length -le 3) { throw 'Use a dedicated package content folder, not a drive root.' }
    $path = Join-Path $root 'OSDPackage.json'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        if ($AllowLegacy) { return $null }
        throw 'OSDPackage.json is required for this installation. Use a package built by the new provider.'
    }
    if ((Get-Item -LiteralPath $path).Length -gt 16777216) { throw 'Package manifest is unexpectedly large.' }
    $manifest = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ([int]$manifest.SchemaVersion -ne 2 -or $manifest.Type -ne $Type -or $manifest.OEM -notin @('HP','Dell') -or $manifest.Architecture -ne 'x64') { throw 'Package manifest schema, type, OEM or architecture was not recognized.' }
    if ($null -eq $Hardware) { $Hardware = Get-OSDClientHardware }
    $ids = @($manifest.PlatformIds)
    if ($ids.Count -eq 0 -or @($ids | Where-Object { $_ -notmatch '^[A-Fa-f0-9]{4}$' }).Count -gt 0 -or
        $Hardware.OEM -ne $manifest.OEM -or @($Hardware.PlatformIds | Where-Object { $ids -contains $_ }).Count -eq 0) {
        throw 'The package platform/OEM does not match this device.'
    }
    $files = @($manifest.Files); $seen = @{}
    if ($files.Count -eq 0) { throw 'Package manifest has no content files.' }
    foreach ($file in $files) {
        $relative = [string]$file.Path
        if ([string]::IsNullOrWhiteSpace($relative) -or [IO.Path]::IsPathRooted($relative) -or $relative -match '(^|[\\/])\.\.?([\\/]|$)|[\x00-\x1f:]' -or $relative -ieq 'OSDPackage.json') { throw 'Manifest contains an unsafe relative file path.' }
        $resolved = [IO.Path]::GetFullPath((Join-Path $root $relative))
        if (-not $resolved.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) -or $seen.ContainsKey($resolved)) { throw 'Manifest contains an outside-scope or duplicate file.' }
        $seen[$resolved] = $true
        $item = Get-Item -LiteralPath $resolved -Force -ErrorAction Stop
        if ($item.PSIsContainer -or $item.Length -ne [long]$file.Size -or [string]$file.SHA256 -notmatch '^[A-Fa-f0-9]{64}$' -or
            (Get-FileHash -LiteralPath $resolved -Algorithm SHA256).Hash -ine $file.SHA256) { throw "Package content integrity failed: '$relative'." }
    }
    foreach ($file in @(Get-ChildItem -LiteralPath $root -File -Recurse -Force -ErrorAction Stop)) {
        if ($file.FullName -ine $path -and -not $seen.ContainsKey($file.FullName)) { throw "Unlisted content file in the downloaded package: '$($file.Name)'." }
    }
    return $manifest
}

function Assert-OSDClientHPExecutable {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [switch]$AllowWindowsCatalog, [scriptblock]$Logger)
    $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    $status = [string]$signature.Status
    $type = [string](Get-OSDClientProperty $signature SignatureType 'Unknown')
    $subject = [string](Get-OSDClientProperty $signature.SignerCertificate Subject '')
    $message = [string](Get-OSDClientProperty $signature StatusMessage '')
    $details = "File='$Path'; Status=$status; SignatureType=$type; Signer='$subject'; Message='$message'."
    if ($status -ne 'Valid' -or $null -eq $signature.SignerCertificate) {
        throw "Windows could not validate the firmware executable signature. $details"
    }
    $hpPublisher = $subject -match '(?i)(?:^|,\s*)O=(?:"?HP Inc\.?"?|"?Hewlett-Packard(?: Company| Development Company,? L\.P\.)?"?)(?:,|$)'
    # Get-AuthenticodeSignature prefers an installed Windows catalog over the
    # embedded HP signature. A catalog signed by Microsoft's hardware publisher
    # is legitimate here: the caller has already verified the HP package's
    # platform and every file's SHA-256 against its build manifest.
    $windowsHardwareCatalog = $AllowWindowsCatalog -and $type -eq 'Catalog' -and
        $subject -match '(?i)(?:^|,\s*)CN="?Microsoft Windows Hardware Compatibility Publisher"?(?:,|$)' -and
        $subject -match '(?i)(?:^|,\s*)O="?Microsoft Corporation"?(?:,|$)'
    if (-not $hpPublisher -and -not $windowsHardwareCatalog) {
        throw "The firmware executable signature is valid, but its publisher is not recognized for this HP package. $details"
    }
    if ($null -ne $Logger) {
        $accepted = if ($windowsHardwareCatalog) { 'Microsoft hardware catalog, with HP package manifest verified' } else { 'HP publisher' }
        & $Logger "Firmware signature accepted ($accepted). $details" '1'
    }
}

function ConvertTo-OSDClientArgument {
    param([AllowEmptyString()][string]$Value)
    if ($Value -match '[\x00\r\n]') { throw 'Invalid process argument.' }
    return '"' + ([regex]::Replace([regex]::Replace($Value, '(\\*)"', '$1$1\"'), '(\\+)$', '$1$1')) + '"'
}

function Invoke-OSDClientProcess {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$FilePath, [string[]]$Arguments = @(), [string]$RawArguments,
        [string]$WorkingDirectory, [ValidateRange(1, 21600)][int]$TimeoutSeconds = 1800, [string]$OutputPath)
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $FilePath
    $start.Arguments = if ($PSBoundParameters.ContainsKey('RawArguments')) { $RawArguments } else { @($Arguments | ForEach-Object { ConvertTo-OSDClientArgument $_ }) -join ' ' }
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true; $start.WindowStyle = 'Hidden'
    $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
    if ($WorkingDirectory) { $start.WorkingDirectory = $WorkingDirectory }
    $process = New-Object Diagnostics.Process; $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw 'Could not start the installation process.' }
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync()
        $nextProgress = 30
        while ($true) {
            $wait = [int][Math]::Max(1, [Math]::Min(1000, ($TimeoutSeconds * 1000) - $timer.Elapsed.TotalMilliseconds))
            if ($process.WaitForExit($wait)) { break }
            if ($timer.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                # Never kill a driver/firmware installer. Result is unknown, NOT successful.
                throw "Installation wait exceeded ${TimeoutSeconds}s (PID $($process.Id)). The process was NOT killed. Do not reboot while firmware tooling is running; inspect its logs before continuing."
            }
            if ($timer.Elapsed.TotalSeconds -ge $nextProgress) {
                $progress = "Installer still running: PID $($process.Id), $([int]$timer.Elapsed.TotalSeconds)s elapsed (limit ${TimeoutSeconds}s)."
                Write-Host $progress
                if ($OutputPath) { $progress | Add-Content -LiteralPath $OutputPath -Encoding UTF8 -ErrorAction Stop }
                $nextProgress += 30
            }
        }
        $remaining = [int][Math]::Max(1, ($TimeoutSeconds * 1000) - $timer.Elapsed.TotalMilliseconds)
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), $remaining)) { throw 'Installer exited but its output handles stayed open past the deadline. The result is not accepted as success.' }
        $output = $stdout.GetAwaiter().GetResult(); $errorText = $stderr.GetAwaiter().GetResult()
        if ($OutputPath) { @($output, $errorText) | Add-Content -LiteralPath $OutputPath -Encoding UTF8 -ErrorAction Stop }
        [pscustomobject]@{ ExitCode = [int]$process.ExitCode; StandardOutput = $output; StandardError = $errorText }
    } finally { $process.Dispose() }
}

function Assert-OSDClientAdministrator {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run installation as Administrator/SYSTEM.' }
}

Export-ModuleMember -Function Get-OSDClientProperty, ConvertTo-OSDBIOSVersion, Get-OSDClientHardware, Get-OSDDellPlatformId, Get-OSDHPPlatformId, Assert-OSDClientLocalPath, Read-OSDClientManifest, Assert-OSDClientHPExecutable, ConvertTo-OSDClientArgument, Invoke-OSDClientProcess, Assert-OSDClientAdministrator
