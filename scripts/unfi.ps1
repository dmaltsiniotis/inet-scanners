# PowerShell version 7 or greater is required for this script due to the use of the SkipCertificateCheck parameter in Invoke-RestMethod.
# If you are using an older version of PowerShell, you can enable insecure TLS mode to ignore certificate errors.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ControllerUrl,

    [Parameter(Mandatory = $true)]
    [string]$ApiKey,

    [string]$SourcesPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'sources.json'),

    [switch]$IgnoreCertificateErrors,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ObjectPrefix = 'netscan_'

function Normalize-Ipv4Entry {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    if ($Value -match '/32$') {
        return ($Value -replace '/32$', '')
    }

    return $Value
}

function Get-NormalizedControllerUrl {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ControllerUrl
    )

    if ($ControllerUrl -match '^https?://') {
        return $ControllerUrl.TrimEnd('/')
    }

    return ('https://{0}' -f $ControllerUrl.TrimEnd('/'))
}

function Get-Sites {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ControllerUrl,

        [Parameter(Mandatory = $true)]
        [string]$ApiKey,

        [switch]$IgnoreCertificateErrors
    )

    $baseUrl = Get-NormalizedControllerUrl -ControllerUrl $ControllerUrl
    $sitesUri = ('{0}/proxy/network/integration/v1/sites' -f $baseUrl)
    $headers = @{
        'X-API-KEY' = $ApiKey
        'Accept'    = 'application/json'
    }

    $invokeParams = @{
        Method  = 'GET'
        Uri     = $sitesUri
        Headers = $headers
    }

    if ($PSVersionTable.PSVersion.Major -lt 6) {
        $invokeParams['UseBasicParsing'] = $true
        if ($IgnoreCertificateErrors) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            [System.Net.ServicePointManager]::ServerCertificateValidationCallback =
                [System.Net.Security.RemoteCertificateValidationCallback]{ param($s, $c, $ch, $e); $true }
        }
    } elseif ($IgnoreCertificateErrors) {
        $invokeParams['SkipCertificateCheck'] = $true
    }

    Write-Host ('Fetching sites from {0}...' -f $sitesUri)

    $response = Invoke-RestMethod @invokeParams
    return @($response.data)
}

function New-UniFiRequestParams {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('GET', 'POST', 'PUT', 'DELETE')]
        [string]$Method,

        [Parameter(Mandatory = $true)]
        [string]$Uri,

        [Parameter(Mandatory = $true)]
        [string]$ApiKey,

        [switch]$IgnoreCertificateErrors,

        [object]$Body
    )

    $headers = @{
        'X-API-KEY'   = $ApiKey
        'Accept'      = 'application/json'
        'Content-Type' = 'application/json'
    }

    $invokeParams = @{
        Method  = $Method
        Uri     = $Uri
        Headers = $headers
    }

    if ($PSVersionTable.PSVersion.Major -lt 6) {
        $invokeParams['UseBasicParsing'] = $true
        if ($IgnoreCertificateErrors) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            [System.Net.ServicePointManager]::ServerCertificateValidationCallback =
                [System.Net.Security.RemoteCertificateValidationCallback]{ param($s, $c, $ch, $e); $true }
        }
    } elseif ($IgnoreCertificateErrors) {
        $invokeParams['SkipCertificateCheck'] = $true
    }

    if ($null -ne $Body) {
        $invokeParams['Body'] = ($Body | ConvertTo-Json -Depth 20)
    }

    return $invokeParams
}

function Get-TrafficMatchingLists {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ControllerUrl,

        [Parameter(Mandatory = $true)]
        [string]$ApiKey,

        [Parameter(Mandatory = $true)]
        [string]$SiteId,

        [switch]$IgnoreCertificateErrors
    )

    $baseUrl = Get-NormalizedControllerUrl -ControllerUrl $ControllerUrl
    $uri = ('{0}/proxy/network/integration/v1/sites/{1}/traffic-matching-lists' -f $baseUrl, $SiteId)
    $invokeParams = New-UniFiRequestParams -Method 'GET' -Uri $uri -ApiKey $ApiKey -IgnoreCertificateErrors:$IgnoreCertificateErrors
    $response = Invoke-RestMethod @invokeParams

    if ($null -ne $response.data) {
        return @($response.data)
    }

    return @($response)
}

function Get-FirewallZones {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ControllerUrl,

        [Parameter(Mandatory = $true)]
        [string]$ApiKey,

        [Parameter(Mandatory = $true)]
        [string]$SiteId,

        [switch]$IgnoreCertificateErrors
    )

    $baseUrl = Get-NormalizedControllerUrl -ControllerUrl $ControllerUrl
    $uri = ('{0}/proxy/network/integration/v1/sites/{1}/firewall/zones' -f $baseUrl, $SiteId)
    $invokeParams = New-UniFiRequestParams -Method 'GET' -Uri $uri -ApiKey $ApiKey -IgnoreCertificateErrors:$IgnoreCertificateErrors
    $response = Invoke-RestMethod @invokeParams

    if ($null -ne $response.data) {
        return @($response.data)
    }

    return @($response)
}

function Get-DefaultZoneIds {
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Zones
    )

    $externalZone = $Zones | Where-Object { ([string]$_.name).ToLowerInvariant() -eq 'external' } | Select-Object -First 1
    $internalZone = $Zones | Where-Object { ([string]$_.name).ToLowerInvariant() -eq 'internal' } | Select-Object -First 1

    if ($null -eq $externalZone) {
        throw 'Could not find firewall zone named External.'
    }

    if ($null -eq $internalZone) {
        throw 'Could not find firewall zone named Internal.'
    }

    return [pscustomobject]@{
        ExternalZoneId = [string]$externalZone.id
        InternalZoneId = [string]$internalZone.id
    }
}

function Get-FirewallPolicies {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ControllerUrl,

        [Parameter(Mandatory = $true)]
        [string]$ApiKey,

        [Parameter(Mandatory = $true)]
        [string]$SiteId,

        [switch]$IgnoreCertificateErrors
    )

    $baseUrl = Get-NormalizedControllerUrl -ControllerUrl $ControllerUrl
    $uri = ('{0}/proxy/network/integration/v1/sites/{1}/firewall/policies?offset=0&limit=100&filter=name.like(''{2}*'')' -f $baseUrl, $SiteId, $ObjectPrefix)
    $invokeParams = New-UniFiRequestParams -Method 'GET' -Uri $uri -ApiKey $ApiKey -IgnoreCertificateErrors:$IgnoreCertificateErrors
    $response = Invoke-RestMethod @invokeParams

    if ($null -ne $response.data) {
        return @($response.data)
    }

    return @($response)
}

function Get-IpVersionForPolicy {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('ipv4', 'ipv6')]
        [string]$Family
    )

    if ($Family -eq 'ipv4') {
        return 'IPV4'
    }

    return 'IPV6'
}

function New-FirewallPolicyPayload {
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$NormalizedSource,

        [Parameter(Mandatory = $true)]
        [string]$TrafficMatchingListId,

        [Parameter(Mandatory = $true)]
        [string]$ExternalZoneId,

        [Parameter(Mandatory = $true)]
        [string]$InternalZoneId
    )

    return @{
        enabled = $true
        name = [string]$NormalizedSource.name
        description = ('Auto-generated firewall policy for {0}' -f [string]$NormalizedSource.name)
        action = @{
            type = 'BLOCK'
        }
        source = @{
            zoneId = $ExternalZoneId
            trafficFilter = @{
                type = 'IP_ADDRESS'
                ipAddressFilter = @{
                    type = 'TRAFFIC_MATCHING_LIST'
                    trafficMatchingListId = $TrafficMatchingListId
                    matchOpposite = $false
                }
            }
        }
        destination = @{
            zoneId = $InternalZoneId
        }
        ipProtocolScope = @{
            ipVersion = (Get-IpVersionForPolicy -Family $NormalizedSource.family)
        }
        loggingEnabled = $true
    }
}

function Test-FirewallPolicyNeedsUpdate {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Existing,

        [Parameter(Mandatory = $true)]
        [hashtable]$Desired
    )

    if ([string]$Existing.name -ne [string]$Desired.name) { return $true }
    if ([string]$Existing.action.type -ne [string]$Desired.action.type) { return $true }
    if ([string]$Existing.source.zoneId -ne [string]$Desired.source.zoneId) { return $true }
    if ([string]$Existing.destination.zoneId -ne [string]$Desired.destination.zoneId) { return $true }
    if ([string]$Existing.source.trafficFilter.type -ne [string]$Desired.source.trafficFilter.type) { return $true }
    if ([string]$Existing.source.trafficFilter.ipAddressFilter.type -ne [string]$Desired.source.trafficFilter.ipAddressFilter.type) { return $true }
    if ([string]$Existing.source.trafficFilter.ipAddressFilter.trafficMatchingListId -ne [string]$Desired.source.trafficFilter.ipAddressFilter.trafficMatchingListId) { return $true }
    if ([string]$Existing.ipProtocolScope.ipVersion -ne [string]$Desired.ipProtocolScope.ipVersion) { return $true }

    return $false
}

function Upsert-FirewallPolicy {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ControllerUrl,

        [Parameter(Mandatory = $true)]
        [string]$ApiKey,

        [Parameter(Mandatory = $true)]
        [string]$SiteId,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$NormalizedSource,

        [Parameter(Mandatory = $true)]
        [string]$TrafficMatchingListId,

        [Parameter(Mandatory = $true)]
        [string]$ExternalZoneId,

        [Parameter(Mandatory = $true)]
        [string]$InternalZoneId,

        [Parameter(Mandatory = $true)]
        [object[]]$ExistingPolicies,

        [switch]$IgnoreCertificateErrors,

        [switch]$DryRun
    )

    $baseUrl = Get-NormalizedControllerUrl -ControllerUrl $ControllerUrl
    $desired = New-FirewallPolicyPayload -NormalizedSource $NormalizedSource -TrafficMatchingListId $TrafficMatchingListId -ExternalZoneId $ExternalZoneId -InternalZoneId $InternalZoneId

    $existing = $ExistingPolicies | Where-Object {
        $_.name -eq $desired.name
    } | Select-Object -First 1

    if ($null -eq $existing) {
        $createUri = ('{0}/proxy/network/integration/v1/sites/{1}/firewall/policies' -f $baseUrl, $SiteId)
        if ($DryRun) {
            Write-Host ('[DryRun] Would create firewall policy on site {0}: {1}' -f $SiteId, $desired.name)
            return 'dryrun-create'
        }

        Write-Host ('Creating firewall policy on site {0}: {1}' -f $SiteId, $desired.name)
        $createParams = New-UniFiRequestParams -Method 'POST' -Uri $createUri -ApiKey $ApiKey -IgnoreCertificateErrors:$IgnoreCertificateErrors -Body $desired
        [void](Invoke-RestMethod @createParams)
        return 'created'
    }

    if (-not (Test-FirewallPolicyNeedsUpdate -Existing $existing -Desired $desired)) {
        Write-Host ('Firewall policy already current on site {0}: {1}' -f $SiteId, $desired.name)
        return 'unchanged'
    }

    $updateUri = ('{0}/proxy/network/integration/v1/sites/{1}/firewall/policies/{2}' -f $baseUrl, $SiteId, $existing.id)
    if ($DryRun) {
        Write-Host ('[DryRun] Would update firewall policy on site {0}: {1}' -f $SiteId, $desired.name)
        return 'dryrun-update'
    }

    Write-Host ('Updating firewall policy on site {0}: {1}' -f $SiteId, $desired.name)
    $updateParams = New-UniFiRequestParams -Method 'PUT' -Uri $updateUri -ApiKey $ApiKey -IgnoreCertificateErrors:$IgnoreCertificateErrors -Body $desired
    [void](Invoke-RestMethod @updateParams)
    return 'updated'
}

function Get-MatchingItemType {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    if ($Value -match '/') {
        return 'SUBNET'
    }

    return 'IP_ADDRESS'
}

function Get-MatchingListType {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('ipv4', 'ipv6')]
        [string]$Family
    )

    if ($Family -eq 'ipv4') {
        return 'IPV4_ADDRESSES'
    } elseif ($Family -eq 'ipv6') {
        return 'IPV6_ADDRESSES'
    }

    Write-Error ('Unsupported address family: {0}' -f $Family)
    exit 1
}

function New-TrafficMatchingListPayloads {
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$NormalizedSource
    )

    $payloads = New-Object System.Collections.Generic.List[object]

    [void]$payloads.Add(@{
        type  = (Get-MatchingListType -Family $NormalizedSource.family)
        name  = [string]$NormalizedSource.name
        items = @($NormalizedSource.values | ForEach-Object {
            @{ type = (Get-MatchingItemType -Value ([string]$_)); value = [string]$_ }
        })
    })

    return $payloads.ToArray()
}

function Get-ExistingMatchingListValues {
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Items
    )

    return @($Items | ForEach-Object {
        if ($_ -is [string]) {
            [string]$_
        } elseif ($null -ne $_.value) {
            [string]$_.value
        }
    } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

function Test-TrafficMatchingListNeedsUpdate {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Existing,

        [Parameter(Mandatory = $true)]
        [hashtable]$Desired
    )

    if ([string]$Existing.name -ne [string]$Desired.name) { return $true }
    if ([string]$Existing.type -ne [string]$Desired.type) { return $true }

    $existingValues = @(Get-ExistingMatchingListValues -Items @($Existing.items) | Sort-Object -Unique)
    $desiredValues = @($Desired.items | ForEach-Object { [string]$_.value } | Sort-Object -Unique)

    if ($existingValues.Count -ne $desiredValues.Count) {
        return $true
    }

    return $null -ne (Compare-Object -ReferenceObject $existingValues -DifferenceObject $desiredValues)
}

function Upsert-TrafficMatchingList {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ControllerUrl,

        [Parameter(Mandatory = $true)]
        [string]$ApiKey,

        [Parameter(Mandatory = $true)]
        [string]$SiteId,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$NormalizedSource,

        [Parameter(Mandatory = $true)]
        [object[]]$ExistingLists,

        [switch]$IgnoreCertificateErrors,

        [switch]$DryRun
    )

    $baseUrl = Get-NormalizedControllerUrl -ControllerUrl $ControllerUrl
    $results = New-Object System.Collections.Generic.List[string]

    foreach ($desired in (New-TrafficMatchingListPayloads -NormalizedSource $NormalizedSource)) {
        $existing = $ExistingLists | Where-Object {
            $_.name -eq $desired.name -and $_.type -eq $desired.type
        } | Select-Object -First 1

        if ($null -eq $existing) {
            $createUri = ('{0}/proxy/network/integration/v1/sites/{1}/traffic-matching-lists' -f $baseUrl, $SiteId)
            if ($DryRun) {
                Write-Host ('[DryRun] Would create traffic matching list on site {0}: {1}' -f $SiteId, $desired.name)
                [void]$results.Add('dryrun-create')
            } else {
                Write-Host ('Creating traffic matching list on site {0}: {1}' -f $SiteId, $desired.name)
                $createParams = New-UniFiRequestParams -Method 'POST' -Uri $createUri -ApiKey $ApiKey -IgnoreCertificateErrors:$IgnoreCertificateErrors -Body $desired
                [void](Invoke-RestMethod @createParams)
                [void]$results.Add('created')
            }
            continue
        }

        if (-not (Test-TrafficMatchingListNeedsUpdate -Existing $existing -Desired $desired)) {
            Write-Host ('Traffic matching list already current on site {0}: {1}' -f $SiteId, $desired.name)
            [void]$results.Add('unchanged')
            continue
        }

        $updateUri = ('{0}/proxy/network/integration/v1/sites/{1}/traffic-matching-lists/{2}' -f $baseUrl, $SiteId, $existing.id)
        if ($DryRun) {
            Write-Host ('[DryRun] Would update traffic matching list on site {0}: {1}' -f $SiteId, $desired.name)
            [void]$results.Add('dryrun-update')
        } else {
            Write-Host ('Updating traffic matching list on site {0}: {1}' -f $SiteId, $desired.name)
            $updateParams = New-UniFiRequestParams -Method 'PUT' -Uri $updateUri -ApiKey $ApiKey -IgnoreCertificateErrors:$IgnoreCertificateErrors -Body $desired
            [void](Invoke-RestMethod @updateParams)
            [void]$results.Add('updated')
        }
    }

    return $results.ToArray()
}

function Get-NormalizedSources {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcesPath
    )

    if (-not (Test-Path -LiteralPath $SourcesPath)) {
        throw ('sources.json not found at: {0}' -f $SourcesPath)
    }

    $doc = Get-Content -LiteralPath $SourcesPath -Raw | ConvertFrom-Json

    if ($null -eq $doc.sources -or $doc.sources.Count -eq 0) {
        return @()
    }

    $flattened = New-Object System.Collections.Generic.List[object]

    foreach ($source in $doc.sources) {
        $sourceName = [string]$source.name

        $ipv4List = @()
        if ($null -ne $source.ipv4) {
            $ipv4List = @($source.ipv4 | ForEach-Object { Normalize-Ipv4Entry -Value ([string]$_) })
        }

        $ipv6List = @()
        if ($null -ne $source.ipv6) {
            $ipv6List = @($source.ipv6 | ForEach-Object { [string]$_ })
        }

        if ($ipv4List.Count -gt 0) {
            [void]$flattened.Add([pscustomobject]@{
                name   = ("{0}{1}_ipv4" -f $ObjectPrefix, $sourceName)
                family = 'ipv4'
                values = $ipv4List
            })
        }

        if ($ipv6List.Count -gt 0) {
            [void]$flattened.Add([pscustomobject]@{
                name   = ("{0}{1}_ipv6" -f $ObjectPrefix, $sourceName)
                family = 'ipv6'
                values = $ipv6List
            })
        }
    }

    return $flattened.ToArray()
}

$sites = Get-Sites -ControllerUrl $ControllerUrl -ApiKey $ApiKey -IgnoreCertificateErrors:$IgnoreCertificateErrors

if ($null -eq $sites -or $sites.Count -eq 0) {
    Write-Host 'No sites found.'
} else {
    Write-Host ('{0} site(s) found:' -f $sites.Count)
    $sites | Format-Table -AutoSize -Property @(
        @{ Label = 'ID'; Expression = { $_.id } },
        @{ Label = 'Name'; Expression = { $_.name } },
        @{ Label = 'Internal Reference'; Expression = { $_.internalReference } }
    )
}

$normalizedSources = Get-NormalizedSources -SourcesPath $SourcesPath
if ($normalizedSources.Count -eq 0) {
    Write-Host ('No sources found in {0}.' -f $SourcesPath)
    return
}
Write-Host ('Loaded {0} source(s) from {1}' -f $normalizedSources.Count, $SourcesPath)

Write-Host ''
Write-Host 'Source summary:'
$normalizedSources | Format-Table -AutoSize -Property @(
    @{ Label = 'Source'; Expression = { $_.name } },
    @{ Label = 'Family'; Expression = { $_.family } },
    @{ Label = 'Count'; Expression = { @($_.values).Count } }
)

Write-Host ''
if ($DryRun) {
    Write-Host 'Dry run mode enabled. No changes will be made.'
}
Write-Host 'Applying traffic matching lists to all sites...'

foreach ($site in $sites) {
    Write-Host 'Applying traffic matching lists to site:' $site.name
    $siteId = [string]$site.id
    $existingLists = Get-TrafficMatchingLists -ControllerUrl $ControllerUrl -ApiKey $ApiKey -SiteId $siteId -IgnoreCertificateErrors:$IgnoreCertificateErrors

    foreach ($normalizedSource in $normalizedSources) {
        [void](Upsert-TrafficMatchingList -ControllerUrl $ControllerUrl -ApiKey $ApiKey -SiteId $siteId -NormalizedSource $normalizedSource -ExistingLists $existingLists -IgnoreCertificateErrors:$IgnoreCertificateErrors -DryRun:$DryRun)
    }

    # Refresh matching lists after update-inserts so policy creation can resolve IDs.
    $existingLists = Get-TrafficMatchingLists -ControllerUrl $ControllerUrl -ApiKey $ApiKey -SiteId $siteId -IgnoreCertificateErrors:$IgnoreCertificateErrors

    Write-Host 'Applying firewall policies to site:' $site.name
    $zones = Get-FirewallZones -ControllerUrl $ControllerUrl -ApiKey $ApiKey -SiteId $siteId -IgnoreCertificateErrors:$IgnoreCertificateErrors
    $zoneIds = Get-DefaultZoneIds -Zones $zones
    $existingPolicies = Get-FirewallPolicies -ControllerUrl $ControllerUrl -ApiKey $ApiKey -SiteId $siteId -IgnoreCertificateErrors:$IgnoreCertificateErrors

    foreach ($normalizedSource in $normalizedSources) {
        $matchingListType = Get-MatchingListType -Family $normalizedSource.family
        $matchingList = $existingLists | Where-Object {
            $_.name -eq $normalizedSource.name -and $_.type -eq $matchingListType
        } | Select-Object -First 1

        if ($null -eq $matchingList) {
            if ($DryRun) {
                Write-Host ('[DryRun] Would create firewall policy on site {0}: {1} (after creating traffic matching list {1})' -f $siteId, $normalizedSource.name)
                continue
            }

            Write-Host ('Skipping firewall policy for {0} on site {1} because the traffic matching list was not found.' -f $normalizedSource.name, $siteId)
            continue
        }

        [void](Upsert-FirewallPolicy -ControllerUrl $ControllerUrl -ApiKey $ApiKey -SiteId $siteId -NormalizedSource $normalizedSource -TrafficMatchingListId ([string]$matchingList.id) -ExternalZoneId $zoneIds.ExternalZoneId -InternalZoneId $zoneIds.InternalZoneId -ExistingPolicies $existingPolicies -IgnoreCertificateErrors:$IgnoreCertificateErrors -DryRun:$DryRun)

        if (-not $DryRun) {
            $existingPolicies = Get-FirewallPolicies -ControllerUrl $ControllerUrl -ApiKey $ApiKey -SiteId $siteId -IgnoreCertificateErrors:$IgnoreCertificateErrors
        }
    }
}

