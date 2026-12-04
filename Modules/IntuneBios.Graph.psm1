# Certificate-only Graph publisher. No DAT API, GitHub, UI or interactive login.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function ConvertTo-IBBase64Url {
    param([byte[]]$Bytes)
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
}
function Connect-IBGraph {
    param([Parameter(Mandatory)]$Config)
    foreach ($name in @('TenantId','ClientId')) {
        if ([string]$Config.$name -notmatch '^[a-fA-F0-9-]{36}$') { throw "Configure a valid $name before publishing." }
        [guid]$Config.$name | Out-Null
    }
    if ($Config.CertificateStore -notin @('CurrentUser','LocalMachine')) { throw 'CertificateStore must be CurrentUser or LocalMachine.' }
    $thumb = ([string]$Config.CertificateThumbprint).Replace(' ','')
    if ($thumb -notmatch '^[a-fA-F0-9]{40}$') { throw 'Configure CertificateThumbprint before publishing.' }
    $cert = Get-Item -LiteralPath "Cert:\$($Config.CertificateStore)\My\$thumb" -ErrorAction Stop
    if (-not $cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date)) { throw 'A valid certificate with accessible private key is required.' }
    $authority = "https://login.microsoftonline.com/$($Config.TenantId)/oauth2/v2.0/token"
    $epoch = [datetime]::SpecifyKind([datetime]'1970-01-01', [DateTimeKind]::Utc)
    $now = [long]([DateTime]::UtcNow - $epoch).TotalSeconds
    $header = @{ alg='RS256'; typ='JWT'; x5t=(ConvertTo-IBBase64Url $cert.GetCertHash()) }
    $payload = @{ aud=$authority; iss=$Config.ClientId; sub=$Config.ClientId; jti=[guid]::NewGuid().ToString(); nbf=$now-60; exp=$now+600 }
    $unsigned = (ConvertTo-IBBase64Url ([Text.Encoding]::UTF8.GetBytes(($header | ConvertTo-Json -Compress)))) + '.' + (ConvertTo-IBBase64Url ([Text.Encoding]::UTF8.GetBytes(($payload | ConvertTo-Json -Compress))))
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    try { $signature = $rsa.SignData([Text.Encoding]::UTF8.GetBytes($unsigned), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1) }
    finally { $rsa.Dispose() }
    $token = Invoke-RestMethod -Uri $authority -Method Post -TimeoutSec $Config.Timeouts.GraphSeconds -Body @{
        client_id=$Config.ClientId; scope='https://graph.microsoft.com/.default'; grant_type='client_credentials'
        client_assertion_type='urn:ietf:params:oauth:client-assertion-type:jwt-bearer'; client_assertion=($unsigned + '.' + (ConvertTo-IBBase64Url $signature))
    }
    [pscustomobject]@{ Config=$Config; Token=$token.access_token; Expires=[DateTime]::UtcNow.AddSeconds([int]$token.expires_in-120) }
}
function Invoke-IBGraph {
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Path, [ValidateSet('GET','POST','PATCH')][string]$Method='GET', $Body)
    if ($Path -notmatch '^/deviceAppManagement/mobileApps(?:[/?]|$)') { throw 'Graph path outside application publishing scope.' }
    if ([DateTime]::UtcNow -ge $Context.Expires) {
        $fresh = Connect-IBGraph $Context.Config
        $Context.Token=$fresh.Token; $Context.Expires=$fresh.Expires
    }
    $args = @{ Uri=('https://graph.microsoft.com/beta'+$Path); Method=$Method; Headers=@{Authorization=('Bearer '+$Context.Token)}; TimeoutSec=$Context.Config.Timeouts.GraphSeconds; ErrorAction='Stop' }
    if ($null -ne $Body) { $args.ContentType='application/json; charset=utf-8'; $args.Body=($Body | ConvertTo-Json -Depth 20 -Compress) }
    for ($attempt=1; $attempt -le 3; $attempt++) {
        try { return Invoke-RestMethod @args }
        catch {
            $status=0
            if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { $status=[int]$_.Exception.Response.StatusCode }
            # Never blindly retry POST app/content creation after an uncertain response.
            if ($Method -eq 'POST' -or $status -notin @(429,503,504) -or $attempt -eq 3) { throw }
            Start-Sleep -Seconds (5*$attempt)
        }
    }
}
function Get-IBEncryptionInfo {
    param([Parameter(Mandatory)][string]$PackagePath, [Parameter(Mandatory)][string]$WorkRoot)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($PackagePath)
    try {
        $metadata = @($zip.Entries | Where-Object { $_.FullName -eq 'IntuneWinPackage/Metadata/Detection.xml' })
        $contents = @($zip.Entries | Where-Object { $_.FullName -like 'IntuneWinPackage/Contents/*' -and $_.Name })
        if ($metadata.Count -ne 1 -or $contents.Count -ne 1) { throw 'Unexpected .intunewin structure.' }
        $reader = New-Object IO.StreamReader($metadata[0].Open())
        try { $xmlText=$reader.ReadToEnd() } finally { $reader.Dispose() }
        $settings=New-Object Xml.XmlReaderSettings; $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit; $settings.XmlResolver=$null
        $xmlReader=[Xml.XmlReader]::Create((New-Object IO.StringReader($xmlText)),$settings)
        try { $doc=New-Object Xml.XmlDocument; $doc.XmlResolver=$null; $doc.Load($xmlReader) } finally { $xmlReader.Dispose() }
        $info=$doc.ApplicationInfo; $enc=$info.EncryptionInfo
        $encryptedPath=Join-Path $WorkRoot 'EncryptedContent.bin'
        $input=$contents[0].Open(); $output=[IO.File]::Open($encryptedPath,'CreateNew','Write','None')
        try { $input.CopyTo($output) } finally { $input.Dispose(); $output.Dispose() }
        $encryption=@{}
        foreach ($field in @('EncryptionKey','InitializationVector','Mac','MacKey','ProfileIdentifier','FileDigest','FileDigestAlgorithm')) {
            $value=[string]$enc.$field
            if (-not $value) { throw "Encryption metadata $field missing." }
            $encryption[$field.Substring(0,1).ToLowerInvariant()+$field.Substring(1)]=$value
        }
        [pscustomobject]@{ Path=$encryptedPath; Name=[string]$info.FileName; Size=[long]$info.UnencryptedContentSize; SizeEncrypted=(Get-Item -LiteralPath $encryptedPath).Length; Encryption=$encryption }
    } finally { $zip.Dispose() }
}
function Send-IBBlob {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$SasUri, [Parameter(Mandatory)]$Config)
    $uri=[uri]$SasUri
    if ($uri.Scheme -ne 'https' -or $uri.Host -notmatch '\.blob\.core\.windows\.net$') { throw 'Upload endpoint must be an Intune-issued Azure Blob HTTPS SAS URL.' }
    $deadline=[DateTime]::UtcNow.AddSeconds($Config.Timeouts.UploadSeconds)
    $stream=[IO.File]::OpenRead($Path); $ids=@(); $index=0; $sent=0L
    $buffer=New-Object byte[] (4MB)
    try {
        while ($stream.Position -lt $stream.Length) {
            if ([DateTime]::UtcNow -ge $deadline) { throw 'Blob upload deadline exceeded.' }
            $count=0
            while ($count -lt $buffer.Length) {
                $read=$stream.Read($buffer,$count,$buffer.Length-$count)
                if ($read -eq 0) { break }; $count+=$read
            }
            $id=[Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(('{0:D8}' -f $index)))
            $url=$SasUri+'&comp=block&blockid='+[uri]::EscapeDataString($id)
            for ($attempt=1; $attempt -le 3; $attempt++) {
                $request=[Net.HttpWebRequest]::Create($url); $request.Method='PUT'; $request.AllowAutoRedirect=$false
                $request.ContentType='application/octet-stream'; $request.ContentLength=$count; $request.Timeout=60000; $request.ReadWriteTimeout=60000
                try {
                    $body=$request.GetRequestStream(); try { $body.Write($buffer,0,$count) } finally { $body.Dispose() }
                    $response=$request.GetResponse(); $response.Dispose(); break
                } catch {
                    if ($_.Exception.Response) { $_.Exception.Response.Dispose() }
                    if ($attempt -eq 3 -or [DateTime]::UtcNow -ge $deadline) { throw 'Azure Blob block upload failed. SAS/token details are not logged.' }
                    Start-Sleep -Seconds (2*$attempt)
                }
            }
            $ids+=$id; $index++; $sent+=$count
            Write-Host ('Intune upload: {0:N0}/{1:N0} MiB' -f ($sent/1MB),($stream.Length/1MB))
        }
        $blockList='<?xml version="1.0" encoding="utf-8"?><BlockList>'+ (($ids | ForEach-Object { '<Latest>'+$_+'</Latest>' }) -join '') + '</BlockList>'
        try { Invoke-RestMethod -Uri ($SasUri+'&comp=blocklist') -Method Put -ContentType 'application/xml' -Body $blockList -TimeoutSec 60 | Out-Null }
        catch { throw 'Azure Blob block-list commit failed. SAS details are not logged.' }
    } finally { $stream.Dispose() }
}
function Wait-IBContentFile {
    param($Context,[string]$Path,[ValidateSet('Uri','Commit')][string]$Phase,[int]$Seconds=300)
    $deadline=[DateTime]::UtcNow.AddSeconds($Seconds)
    do {
        $status=Invoke-IBGraph $Context $Path
        if ($status.uploadState -match 'Failed|TimedOut') { throw "Intune content state: $($status.uploadState)." }
        if ($Phase -eq 'Uri' -and $status.azureStorageUri) { return $status }
        if ($Phase -eq 'Commit' -and $status.uploadState -eq 'commitFileSuccess') { return $status }
        Start-Sleep -Seconds 5
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Intune content $Phase deadline exceeded."
}
function New-IBAppBody {
    param([Parameter(Mandatory)]$Metadata,[Parameter(Mandatory)][string]$Directory)
    $scriptBytes={ param($Name) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((Get-Content -LiteralPath (Join-Path $Directory $Name) -Raw))) }.GetNewClosure()
    $install='powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\Install-BIOS.ps1'
    $detect=@{'@odata.type'='#microsoft.graph.win32LobAppPowerShellScriptRule';ruleType='detection';scriptContent=(& $scriptBytes 'Detect-BIOS.ps1');enforceSignatureCheck=$false;runAs32Bit=$false}
    $require=@{'@odata.type'='#microsoft.graph.win32LobAppPowerShellScriptRule';ruleType='requirement';scriptContent=(& $scriptBytes 'Require-Hardware.ps1');enforceSignatureCheck=$false;runAs32Bit=$false;runAsAccount='system';displayName='Matching OEM and platform';operationType='string';operator='equal';comparisonValue='True'}
    @{
        '@odata.type'='#microsoft.graph.win32LobApp';displayName=$Metadata.DisplayName;description='BIOS package prepared by Intune Bios Manager. Pilot validation required.'
        publisher=$Metadata.OEM;displayVersion=$Metadata.Version;fileName='Install-BIOS.intunewin';setupFilePath='Install-BIOS.ps1'
        installCommandLine=$install;uninstallCommandLine='powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\Uninstall-BIOS.ps1'
        applicableArchitectures='x64';minimumSupportedOperatingSystem=@{v10_1607=$true};notes=$Metadata.Identity
        installExperience=@{runAsAccount='system';deviceRestartBehavior='basedOnReturnCode';maxRunTimeInMinutes=60}
        returnCodes=@(@{returnCode=0;type='success'},@{returnCode=3010;type='softReboot'},@{returnCode=1641;type='hardReboot'},@{returnCode=1618;type='retry'},@{returnCode=1;type='failed'})
        rules=@($detect,$require)
    }
}
function Publish-IBPackage {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)]$Config,[Parameter(Mandatory)][string]$Directory,[switch]$AssignPilot)
    $meta=Get-Content -LiteralPath (Join-Path $Directory 'Package.json') -Raw | ConvertFrom-Json
    $package=Join-Path $Directory 'Win32\Install-BIOS.intunewin'
    if (-not (Test-Path -LiteralPath $package -PathType Leaf)) { throw 'Build the .intunewin file before publishing.' }
    if ($AssignPilot) {
        [guid]$Config.PilotGroupId | Out-Null
        if ($Config.AssignmentIntent -notin @('available','required')) { throw 'Pilot assignment intent must be available or required.' }
    }
    if (-not $PSCmdlet.ShouldProcess($Config.TenantId, "Publish $($meta.DisplayName) to Intune")) { return }
    $context=Connect-IBGraph $Config
    $filter="isof('microsoft.graph.win32LobApp') and displayName eq '"+$meta.DisplayName.Replace("'","''")+"'"
    $page=Invoke-IBGraph $context ('/deviceAppManagement/mobileApps?$filter='+[uri]::EscapeDataString($filter))
    $apps=@($page.value)
    while ($page.PSObject.Properties['@odata.nextLink'] -and $page.'@odata.nextLink') {
        $next=[uri]$page.'@odata.nextLink'
        if ($next.Host -ne 'graph.microsoft.com' -or $next.AbsolutePath -notlike '/beta/deviceAppManagement/mobileApps*') { throw 'Unexpected Graph pagination endpoint.' }
        $page=Invoke-IBGraph $context ($next.PathAndQuery.Substring('/beta'.Length)); $apps+=@($page.value)
    }
    if ($apps.Count -gt 1) { throw 'Duplicate Intune app names. Resolve explicitly before publishing.' }
    $app=$null
    if ($apps.Count -eq 1) {
        if ($apps[0].notes -ne $meta.Identity) { throw 'Existing Intune application identity differs; nothing was overwritten.' }
        if (-not $apps[0].committedContentVersion) { throw 'A previous incomplete upload exists. Inspect/remove that app manually before retrying.' }
        $app=$apps[0]
        Write-Host "Existing committed application retained: $($app.id)"
    } else {
        $app=Invoke-IBGraph $context '/deviceAppManagement/mobileApps' POST (New-IBAppBody $meta $Directory)
        $appPath='/deviceAppManagement/mobileApps/'+$app.id
        $work=Join-Path $Directory ('Upload-'+[guid]::NewGuid().ToString('N').Substring(0,8))
        New-Item -Path $work -ItemType Directory -ErrorAction Stop | Out-Null
        try {
            $info=Get-IBEncryptionInfo $package $work
            $base=$appPath+'/microsoft.graph.win32LobApp/contentVersions'
            $version=Invoke-IBGraph $context $base POST @{}
            $files=$base+'/'+$version.id+'/files'
            $file=Invoke-IBGraph $context $files POST @{'@odata.type'='#microsoft.graph.mobileAppContentFile';name=$info.Name;size=$info.Size;sizeEncrypted=$info.SizeEncrypted;manifest=$null;isDependency=$false}
            $filePath=$files+'/'+$file.id
            $status=Wait-IBContentFile $context $filePath Uri 180
            Send-IBBlob $info.Path $status.azureStorageUri $Config
            Invoke-IBGraph $context ($filePath+'/commit') POST @{fileEncryptionInfo=$info.Encryption} | Out-Null
            Wait-IBContentFile $context $filePath Commit 600 | Out-Null
            Invoke-IBGraph $context $appPath PATCH @{'@odata.type'='#microsoft.graph.win32LobApp';committedContentVersion=[string]$version.id} | Out-Null
            $app=Invoke-IBGraph $context $appPath
            if ($app.committedContentVersion -ne [string]$version.id) { throw 'Committed content version was not confirmed.' }
        } finally {
            # Remove only the unique upload child created by this call, never package sources.
            $expected=[IO.Path]::GetFullPath($Directory).TrimEnd('\')+'\'
            if ([IO.Path]::GetFullPath($work).StartsWith($expected,[StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $work)) { Remove-Item -LiteralPath $work -Recurse -Force }
        }
    }
    $assignedPilot=$false
    if ($AssignPilot -and $PSCmdlet.ShouldProcess($Config.PilotGroupId, "Assign BIOS app $($app.id) to pilot only ($($Config.AssignmentIntent))")) {
        $assignPath='/deviceAppManagement/mobileApps/'+$app.id+'/assignments'
        $current=Invoke-IBGraph $context $assignPath
        $matching=@($current.value | Where-Object { $_.target.PSObject.Properties['groupId'] -and $_.target.groupId -eq $Config.PilotGroupId })
        if ($matching.Count -gt 1 -or ($matching.Count -eq 1 -and $matching[0].intent -ne $Config.AssignmentIntent)) { throw 'Pilot assignment already exists with another intent. Review it in Intune before changing it.' }
        if ($matching.Count -eq 0) {
        # Add one assignment; do NOT replace existing assignments through the /assign action.
        Invoke-IBGraph $context $assignPath POST @{
            '@odata.type'='#microsoft.graph.mobileAppAssignment';intent=$Config.AssignmentIntent
            target=@{'@odata.type'='#microsoft.graph.groupAssignmentTarget';groupId=$Config.PilotGroupId}
            settings=@{'@odata.type'='#microsoft.graph.win32LobAppAssignmentSettings';notifications='showAll'}
        } | Out-Null
        }
        $assignedPilot=$true
    }
    [pscustomobject]@{AppId=$app.id;TenantId=$Config.TenantId;DisplayName=$meta.DisplayName;AssignedPilot=$assignedPilot}
}
Export-ModuleMember -Function Connect-IBGraph,Publish-IBPackage,New-IBAppBody,Get-IBEncryptionInfo,ConvertTo-IBBase64Url
