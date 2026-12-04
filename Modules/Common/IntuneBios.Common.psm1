# Shared Intune BIOS build helpers.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'


function Get-OSDProperty {
    [CmdletBinding()]
    param([AllowNull()]$Object, [Parameter(Mandatory)][string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
    } else {
        $property = $Object.PSObject.Properties[$Name]
        if ($null -ne $property) { return $property.Value }
    }
    return $Default
}

function Test-OSDChildPath {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Parent)
    $child = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $base = [IO.Path]::GetFullPath($Parent).TrimEnd('\')
    return $child.StartsWith($base + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Assert-OSDNoReparsePoint {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [switch]$Recurse)
    $current = ConvertTo-OSDExtendedPath $Path
    while ($current -and $current -ne [IO.Path]::GetPathRoot($current)) {
        if (([IO.File]::GetAttributes($current) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse points are not supported: '$Path'." }
        $current = [IO.Path]::GetDirectoryName($current.TrimEnd('\'))
    }
    if ($Recurse) { Get-OSDContentEntries $Path | Out-Null }
}

function ConvertTo-OSDExtendedPath {
    param([Parameter(Mandatory)][string]$Path)
    if ($Path.StartsWith('\\?\')) { return $Path }
    if ($Path -match '^\\\\[^\\]+\\[^\\]+') { return '\\?\UNC\' + $Path.Substring(2) }
    if ($Path -match '^[A-Za-z]:\\') { return '\\?\' + $Path }
    throw 'Long-path IO requires an absolute local or UNC path.'
}

function Get-OSDContentEntries {
    param([Parameter(Mandatory)][string]$Directory)
    $queue = New-Object 'System.Collections.Generic.Queue[string]'
    $queue.Enqueue((ConvertTo-OSDExtendedPath $Directory))
    while ($queue.Count -gt 0) {
        $parent = $queue.Dequeue()
        if (([IO.File]::GetAttributes($parent) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse points are not supported: '$parent'." }
        foreach ($entry in [IO.Directory]::GetFileSystemEntries($parent)) {
            $attributes = [IO.File]::GetAttributes($entry)
            if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse points are not supported: '$entry'." }
            $fullName = if ($entry.StartsWith('\\?\UNC\')) { '\\' + $entry.Substring(8) } else { $entry.Substring(4) }
            $isDirectory = ($attributes -band [IO.FileAttributes]::Directory) -ne 0
            [pscustomobject]@{ FullName=$fullName; IsDirectory=$isDirectory; Length=if ($isDirectory) { 0L } else { ([IO.FileInfo]::new($entry)).Length } }
            if ($isDirectory) { $queue.Enqueue($entry) }
        }
    }
}

function Get-OSDFileSHA256 {
    param([Parameter(Mandatory)][string]$Path)
    $stream = [IO.File]::OpenRead((ConvertTo-OSDExtendedPath $Path))
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-', '') }
    finally { $algorithm.Dispose(); $stream.Dispose() }
}

function Copy-OSDContentTree {
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination)
    Assert-OSDNoReparsePoint $Source
    Assert-OSDNoReparsePoint $Destination
    foreach ($entry in @(Get-OSDContentEntries $Source)) {
        $relative = $entry.FullName.Substring($Source.TrimEnd('\').Length + 1)
        $target = ConvertTo-OSDExtendedPath ($Destination.TrimEnd('\') + '\' + $relative)
        if ($entry.IsDirectory) { [IO.Directory]::CreateDirectory($target) | Out-Null }
        else {
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
            [IO.File]::Copy((ConvertTo-OSDExtendedPath $entry.FullName), $target, $false)
        }
    }
}

function ConvertTo-OSDSafeSegment {
    param([Parameter(Mandatory)][string]$Value)
    $segment = ($Value -replace '[<>:"/\\|?*\x00-\x1f]', '_').Trim().TrimEnd('.', ' ')
    if ([string]::IsNullOrWhiteSpace($segment) -or $segment -in @('.', '..') -or $segment -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)') {
        throw "Unsafe folder name '$Value'."
    }
    return $segment
}

function ConvertTo-OSDVersionParts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Version)
    $value = $Version.Trim().TrimEnd('.')
    # Dell Command Deploy pack revisions (A01, A12) are not BIOS versions.
    if ($value -match '^(?i:A)(\d+)$') { return @(0L, 0L, 0L, 0L, 1L, [long]$Matches[1]) }
    # Modern HP SMBIOS: 'W74 Ver. 01.10.02'; HP releases: '12.00 A 1'.
    $value = $value -replace '^(?i:[A-Z][A-Z0-9_-]*\s+Ver\.?\s*)', ''
    if ($value -match '^(?i:F)\.(\d+)$') { return @(0L, [long]$Matches[1], 0L, 0L, 0L, 0L) }
    if ($value -notmatch '^(\d+(?:\.\d+){0,3})(?:\s+([A-Za-z])(?:\s+(\d+))?)?$') {
        throw "Version '$Version' cannot be compared safely. Add a version parser in the provider; no downgrade or rebuild will be guessed."
    }
    $number = $Matches[1]; $revision = $Matches[2]; $build = $Matches[3]
    $parts = @(0L, 0L, 0L, 0L, 0L, 0L)
    $numbers = @($number.Split('.'))
    for ($index = 0; $index -lt $numbers.Count; $index++) { $parts[$index] = [long]$numbers[$index] }
    if ($revision) { $parts[4] = [int][char]$revision.ToUpperInvariant() - [int][char]'A' + 1 }
    if ($build) { $parts[5] = [long]$build }
    return $parts
}

function Compare-OSDVersion {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Candidate, [Parameter(Mandatory)][string]$Current)
    $left = @(ConvertTo-OSDVersionParts $Candidate); $right = @(ConvertTo-OSDVersionParts $Current)
    for ($index = 0; $index -lt $left.Count; $index++) {
        if ($left[$index] -gt $right[$index]) { return 1 }
        if ($left[$index] -lt $right[$index]) { return -1 }
    }
    return 0
}

function Assert-OSDHttpsUri {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string[]]$AllowedHosts)
    $parsed = $null
    if (-not [Uri]::TryCreate($Uri, [UriKind]::Absolute, [ref]$parsed) -or $parsed.Scheme -ne 'https' -or
        $parsed.Port -ne 443 -or $parsed.UserInfo -or $parsed.Fragment -or $AllowedHosts -notcontains $parsed.DnsSafeHost) {
        throw "URL is not an allowed HTTPS source: '$Uri'. Configure the exact vendor host, not a wildcard."
    }
    return $parsed
}

function Remove-OSDExpiredBuildLogs {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Directory, [ValidateRange(0, 3650)][int]$RetentionDays, [Parameter(Mandatory)]$LogSession)
    if ($RetentionDays -eq 0) { return }
    Assert-OSDNoReparsePoint $Directory
    $directoryPath = [IO.Path]::GetFullPath($Directory).TrimEnd('\')
    $cutoff = [DateTime]::UtcNow.AddDays(-$RetentionDays)
    $removed = 0
    foreach ($file in @(Get-ChildItem -LiteralPath $directoryPath -File -Force -ErrorAction Stop)) {
        if ($file.Name -notmatch '^PackageBuild-\d{8}-\d{6}-[a-f0-9]{32}\.(log|json)$' -or $file.LastWriteTimeUtc -ge $cutoff) { continue }
        if ($file.FullName -ieq $LogSession.Path -or $file.FullName -ieq $LogSession.SummaryPath) { continue }
        if ([IO.Path]::GetDirectoryName($file.FullName) -ine $directoryPath) { throw 'Log cleanup target is outside the configured log directory.' }
        Assert-OSDNoReparsePoint $file.FullName
        if ($PSCmdlet.ShouldProcess($file.FullName, 'Delete expired build log or summary')) {
            Remove-Item -LiteralPath $file.FullName -ErrorAction Stop
            $removed++
        }
    }
    Write-OSDLog $LogSession "Log cleanup: $removed expired file(s) deleted; retention=$RetentionDays day(s)."
}

function New-OSDLogSession {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Directory, [string]$Prefix = 'PackageBuild')
    New-Item -Path $Directory -ItemType Directory -Force -WhatIf:$false -ErrorAction Stop | Out-Null
    $id = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N')
    [pscustomobject]@{ RunId = $id; Path = Join-Path $Directory "$Prefix-$id.log"; SummaryPath = Join-Path $Directory "$Prefix-$id.json" }
}

function Write-OSDLog {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Session, [Parameter(Mandatory)][string]$Message, [ValidateSet('Info', 'Warning', 'Error')][string]$Level = 'Info')
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    Add-Content -LiteralPath $Session.Path -Value $line -Encoding UTF8 -WhatIf:$false -ErrorAction Stop
}

function Read-OSDSafeXml {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $settings = New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 64000000
    $reader = [Xml.XmlReader]::Create($Path, $settings)
    try { $doc = New-Object Xml.XmlDocument; $doc.XmlResolver = $null; $doc.Load($reader); return ,$doc }
    finally { $reader.Dispose() }
}

function New-OSDContentManifest {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Identity, [Parameter(Mandatory)]$Candidate, [Parameter(Mandatory)][string]$ContentPath, $LogSession)
    if ($Identity.Type -ne 'BIOS') { throw 'Intune Bios Manager builds BIOS packages only.' }
    $manifestPath = Join-Path $ContentPath 'OSDPackage.json'
    if (Test-Path -LiteralPath $manifestPath) { throw 'An extracted package unexpectedly contains OSDPackage.json; refusing to overwrite it.' }
    Assert-OSDNoReparsePoint $ContentPath -Recurse
    $files = @(); $heartbeat = [DateTime]::UtcNow
    if ($null -ne $LogSession) { Write-OSDLog $LogSession 'Building the file-integrity manifest (SHA-256 for every content file).' }
    foreach ($file in @(Get-OSDContentEntries $ContentPath | Where-Object { -not $_.IsDirectory } | Sort-Object FullName)) {
        $files += [pscustomobject]@{ Path = $file.FullName.Substring($ContentPath.TrimEnd('\').Length + 1); Size = $file.Length; SHA256 = Get-OSDFileSHA256 $file.FullName }
        if ($null -ne $LogSession -and ([DateTime]::UtcNow - $heartbeat).TotalSeconds -ge 30) { Write-OSDLog $LogSession "Integrity manifest: $($files.Count) files hashed."; $heartbeat = [DateTime]::UtcNow }
    }
    $manifest = [ordered]@{
        SchemaVersion = 2; Type = $Identity.Type; OEM = $Identity.OEM; Model = $Identity.Model
        PlatformIds = @($Identity.PlatformIds); Version = $Candidate.Version
        FirmwareFamily = [string](Get-OSDProperty $Candidate FirmwareFamily '')
        TargetOS = $null
        Architecture = $Identity.OS.Architecture; ReleaseDate = $Candidate.ReleaseDate
        Source = [ordered]@{ Id = $Candidate.SoftPaqId; Url = $Candidate.Url; SHA256 = $Candidate.SHA256 }
        Files = $files
    }
    ConvertTo-Json -InputObject $manifest -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding UTF8 -ErrorAction Stop
    return $manifestPath
}

function New-OSDVendorHttpRequest {
    param([Parameter(Mandatory)][Uri]$Uri, [Parameter(Mandatory)][int]$TimeoutMilliseconds)
    $request = [Net.HttpWebRequest]::Create($Uri)
    $request.AllowAutoRedirect = $false
    $request.Timeout = $TimeoutMilliseconds; $request.ReadWriteTimeout = $TimeoutMilliseconds
    $request.UserAgent = 'IntuneBiosManager/1.0'
    return $request
}

function Invoke-OSDDownload {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string]$Destination,
        [Parameter(Mandatory)][string[]]$AllowedHosts, [int]$RequestTimeoutSeconds = 30,
        [int]$TotalTimeoutSeconds = 1800, [ValidateRange(1, 5)][int]$Attempts = 3,
        [long]$ExpectedSize = 0, [AllowEmptyString()][string]$SHA256 = '', $LogSession
    )
    Assert-OSDHttpsUri $Uri $AllowedHosts | Out-Null
    if (Test-Path -LiteralPath $Destination) { throw "Refusing to overwrite a download: '$Destination'." }
    $parent = Split-Path -Parent $Destination
    New-Item -Path $parent -ItemType Directory -Force -WhatIf:$false -ErrorAction Stop | Out-Null
    Assert-OSDNoReparsePoint $parent
    $deadline = [DateTime]::UtcNow.AddSeconds($TotalTimeoutSeconds)
    $partial = $Destination + '.' + [guid]::NewGuid().ToString('N') + '.partial'
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        $response = $null; $output = $null; $stream = $null; $statusCode = 0
        try {
            $location = Assert-OSDHttpsUri $Uri $AllowedHosts
            for ($redirect = 0; $redirect -le 5; $redirect++) {
                $remaining = [int][Math]::Ceiling(($deadline - [DateTime]::UtcNow).TotalSeconds)
                if ($remaining -le 0) { throw 'The total download deadline was exceeded.' }
                $request = New-OSDVendorHttpRequest -Uri $location -TimeoutMilliseconds ([Math]::Min($RequestTimeoutSeconds, $remaining) * 1000)
                # No credentials are forwarded to vendor hosts or redirect targets.
                $response = $request.GetResponse()
                $statusCode = [int]$response.StatusCode
                if ($statusCode -notin @(301, 302, 303, 307, 308)) { break }
                $redirectUri = New-Object Uri($location, $response.Headers['Location'])
                $response.Dispose(); $response = $null
                $location = Assert-OSDHttpsUri $redirectUri.AbsoluteUri $AllowedHosts
                if ($redirect -eq 5) { throw 'Too many vendor URL redirects.' }
            }
            if ($statusCode -ne 200) { throw "Unexpected HTTP status $statusCode." }
            $stream = $response.GetResponseStream()
            $output = [IO.File]::Open($partial, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            $buffer = New-Object byte[] 131072
            $count = 0L; $heartbeat = [DateTime]::UtcNow
            while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                if ([DateTime]::UtcNow -ge $deadline) { throw 'The total download deadline was exceeded.' }
                $output.Write($buffer, 0, $read); $count += $read
                if ($ExpectedSize -gt 0 -and $count -gt $ExpectedSize) { throw 'Downloaded content exceeds the published size.' }
                if ($null -ne $LogSession -and ([DateTime]::UtcNow - $heartbeat).TotalSeconds -ge 30) { Write-OSDLog $LogSession ("Downloading: {0:N0} MiB received." -f ($count / 1MB)); $heartbeat = [DateTime]::UtcNow }
            }
            $output.Dispose(); $output = $null
            if ($count -lt 1024 -or ($ExpectedSize -gt 0 -and $count -ne $ExpectedSize)) { throw "Downloaded size $count does not match expected content ($ExpectedSize bytes when supplied)." }
            if ($SHA256) {
                if ($SHA256 -notmatch '^[A-Fa-f0-9]{64}$' -or (Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash -ine $SHA256) { throw 'Vendor SHA-256 validation failed.' }
            }
            Move-Item -LiteralPath $partial -Destination $Destination -ErrorAction Stop -WhatIf:$false
            return $Destination
        } catch {
            if ($_.Exception -is [Net.WebException] -and $null -ne $_.Exception.Response) { $statusCode = [int]$_.Exception.Response.StatusCode; $_.Exception.Response.Dispose() }
            if ($null -ne $output) { $output.Dispose(); $output = $null }
            if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force -WhatIf:$false -ErrorAction Stop }
            # Do not retry denial, integrity failures, or unapproved redirects.
            $retryable = $statusCode -in @(408, 429, 500, 502, 503, 504) -or ($statusCode -eq 0 -and $_.Exception -is [Net.WebException])
            if (-not $retryable -or $attempt -eq $Attempts -or [DateTime]::UtcNow -ge $deadline) { throw }
            if ($null -ne $LogSession) { Write-OSDLog $LogSession "Transient HP download failure; retry $($attempt + 1)/$Attempts." Warning }
            Start-Sleep -Seconds ([Math]::Min(5, $attempt * 2))
        } finally {
            if ($null -ne $stream) { $stream.Dispose() }
            if ($null -ne $output) { $output.Dispose() }
            if ($null -ne $response) { $response.Dispose() }
        }
    }
}

function Assert-OSDVendorSignature {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [ValidateSet('HP', 'Dell')][string]$OEM = 'HP')
    $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    $publisherPattern = if ($OEM -eq 'Dell') { '(?i)(?:^|,\s*)O="?Dell (?:Inc\.?|Technologies Inc\.?)"?(?:,|$)' } else { '(?i)(?:^|,\s*)O=(?:"?HP Inc\.?"?|"?Hewlett-Packard(?: Company| Development Company,? L\.P\.)?"?)(?:,|$)' }
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.Subject -notmatch $publisherPattern) {
        throw "The executable does not have a valid $OEM publisher signature: '$Path' ($($signature.Status)). Do not bypass trust validation."
    }
}

function ConvertTo-OSDNativeArgument {
    param([AllowEmptyString()][string]$Value)
    if ($Value -match '[\x00\r\n]') { throw 'Invalid native process argument.' }
    # Windows CommandLineToArgvW quoting, including a path ending in a backslash.
    return '"' + ([regex]::Replace([regex]::Replace($Value, '(\\*)"', '$1$1\"'), '(\\+)$', '$1$1')) + '"'
}

function Invoke-OSDProcess {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$FilePath, [string[]]$Arguments = @(), [string]$WorkingDirectory,
        [ValidateRange(1, 21600)][int]$TimeoutSeconds = 600, [switch]$DoNotKillOnTimeout, $LogSession)
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $FilePath
    $start.Arguments = (@($Arguments | ForEach-Object { ConvertTo-OSDNativeArgument $_ }) -join ' ')
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true; $start.WindowStyle = 'Hidden'
    $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
    if ($WorkingDirectory) { $start.WorkingDirectory = $WorkingDirectory }
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw "Failed to start '$FilePath'." }
        $timer = [Diagnostics.Stopwatch]::StartNew(); $nextHeartbeat = 30
        $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync()
        $finished = $false
        while ($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
            $remaining = [int][Math]::Max(1, ($TimeoutSeconds * 1000) - $timer.Elapsed.TotalMilliseconds)
            if ($process.WaitForExit([Math]::Min(1000, $remaining))) { $finished = $true; break }
            if ($null -ne $LogSession -and $timer.Elapsed.TotalSeconds -ge $nextHeartbeat) {
                Write-OSDLog $LogSession ("Helper '{0}' still running: {1:N0}/{2}s, PID {3}." -f [IO.Path]::GetFileName($FilePath), $timer.Elapsed.TotalSeconds, $TimeoutSeconds, $process.Id)
                $nextHeartbeat += 30
            }
        }
        if (-not $finished) {
            if ($DoNotKillOnTimeout) { throw "Process '$FilePath' (PID $($process.Id)) exceeded the wait limit. It was NOT killed; its result is unknown. Do not reboot while firmware tooling is still running." }
            $process.Kill(); $process.WaitForExit()
            throw "Process '$FilePath' exceeded $TimeoutSeconds seconds and was stopped."
        }
        # A child process can inherit redirected handles. Do not let draining
        # stdout/stderr undo the process timeout after the parent has exited.
        $remaining = [int][Math]::Max(1, ($TimeoutSeconds * 1000) - $timer.Elapsed.TotalMilliseconds)
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), $remaining)) { throw "Helper '$FilePath' exited but its output handles did not close before the deadline. Its result is not accepted." }
        [pscustomobject]@{ ExitCode = [int]$process.ExitCode; StandardOutput = $stdout.GetAwaiter().GetResult(); StandardError = $stderr.GetAwaiter().GetResult() }
    } finally { $process.Dispose() }
}

Export-ModuleMember -Function Get-OSDProperty, Test-OSDChildPath, Assert-OSDNoReparsePoint, ConvertTo-OSDExtendedPath, Get-OSDContentEntries, Get-OSDFileSHA256, Copy-OSDContentTree, ConvertTo-OSDSafeSegment, ConvertTo-OSDVersionParts, Compare-OSDVersion, Assert-OSDHttpsUri, Remove-OSDExpiredBuildLogs, New-OSDLogSession, Write-OSDLog, Read-OSDSafeXml, New-OSDContentManifest, New-OSDVendorHttpRequest, Invoke-OSDDownload, Assert-OSDVendorSignature, ConvertTo-OSDNativeArgument, Invoke-OSDProcess
