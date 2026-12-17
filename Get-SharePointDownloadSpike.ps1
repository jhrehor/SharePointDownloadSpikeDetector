#Requires -Version 7.0
#Requires -Modules ExchangeOnlineManagement

<#
.SYNOPSIS
    Reports users who downloaded many SharePoint/OneDrive files in a short window (REPORT ONLY).

.DESCRIPTION
    Reads FileDownloaded and FileSyncDownloadedFull events from the unified audit log with
    Search-UnifiedAuditLog, then finds, for each user, the busiest sliding window of
    -WindowMinutes. Users whose busiest window holds at least -Threshold events are reported.

    This script only reads. It sends no alerts and changes nothing in the tenant.

    Audit events arrive 15 to 60+ minutes after they happen, so the search looks back
    -LookbackMinutes (default 180). Run it on a schedule shorter than the lookback and
    expect the same spike to show up in more than one run.

    Authentication is app-only with a certificate (Exchange.ManageAsApp plus an Entra role
    that can read the audit log, for example Global Reader). Nothing secret is stored in the script.

.PARAMETER AppId
    Application (client) ID of the app registration.

.PARAMETER CertificateThumbprint
    Thumbprint of the certificate in the CurrentUser or LocalMachine store.

.PARAMETER Organization
    Tenant domain, for example contoso.com.

.PARAMETER Threshold
    Minimum number of events inside one window to report a user. Default 100.

.PARAMETER WindowMinutes
    Sliding window length in minutes. Default 15.

.PARAMETER LookbackMinutes
    How far back to search. Default 180. Must be at least WindowMinutes.

.PARAMETER Operations
    Audit operations to count. Default: FileDownloaded, FileSyncDownloadedFull.

.PARAMETER ExcludeUser
    User IDs (UPNs) to ignore, such as service accounts or backup tools.

.PARAMETER AllowedAppId
    Application IDs of known, expected apps (for example an internal connector). Events they
    make are still counted and reported, but a window made up only of allowed-app events gets
    Classification 'AllowedApp' instead of 'Review'. Nothing is hidden.

.PARAMETER IncludeOwnOneDriveSync
    By default, FileSyncDownloadedFull events where the user syncs their own OneDrive
    (SiteUrl is that user's /personal/ site) are ignored, because a normal sync client
    produces hundreds of them. Set this switch to count them.

.PARAMETER StatePath
    JSON file that remembers spikes already reported, so later runs do not report the same
    spike again. A finding is suppressed when it is for the same user and its window overlaps
    (within WindowMinutes) a reported one. It is reported again as 'Escalated' if its event
    count is at least double the earlier count. Entries older than 7 days are dropped.
    Default: %LOCALAPPDATA%\SharePointDownloadSpike\state.json

.PARAMETER IgnoreState
    Report every spike and neither read nor write the state file.

.PARAMETER OutputPath
    CSV path for the report. Default is a timestamped file in the script folder.

.EXAMPLE
    $Params = @{
        AppId                 = '<app-client-id>'
        CertificateThumbprint = '<certificate-thumbprint>'
        Organization          = '<tenant>.com'
    }
    .\Get-SharePointDownloadSpike.ps1 @Params -Verbose
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [guid]$AppId,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9A-Fa-f]{40}$')]
    [string]$CertificateThumbprint,

    [Parameter(Mandatory)]
    [string]$Organization,

    [ValidateRange(1, 100000)]
    [int]$Threshold = 100,

    [ValidateRange(1, 240)]
    [int]$WindowMinutes = 15,

    [ValidateRange(15, 10080)]
    [int]$LookbackMinutes = 180,

    [string[]]$Operations = @('FileDownloaded', 'FileSyncDownloadedFull'),

    [string[]]$ExcludeUser = @(),

    [guid[]]$AllowedAppId = @(),

    [switch]$IncludeOwnOneDriveSync,

    [string]$StatePath = (Join-Path -Path $env:LOCALAPPDATA -ChildPath 'SharePointDownloadSpike\state.json'),

    [switch]$IgnoreState,

    [string]$OutputPath = (Join-Path -Path $PSScriptRoot -ChildPath ('SharePointDownloadSpikes-{0:yyyyMMdd-HHmmss}.csv' -f (Get-Date)))
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region Functions
function Get-DownloadAuditEvent {
    <#
    .SYNOPSIS
        Returns parsed download audit events for a time range, sliced to stay under search limits.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    param(
        [Parameter(Mandatory)][datetime]$StartDate,
        [Parameter(Mandatory)][datetime]$EndDate,
        [Parameter(Mandatory)][string[]]$Operations,
        [ValidateRange(5, 240)][int]$SliceMinutes = 30
    )

    $Seen = [System.Collections.Generic.HashSet[string]]::new()
    $Events = [System.Collections.Generic.List[PSCustomObject]]::new()
    $SliceStart = $StartDate

    while ($SliceStart -lt $EndDate) {
        $SliceEnd = $SliceStart.AddMinutes($SliceMinutes)
        if ($SliceEnd -gt $EndDate) { $SliceEnd = $EndDate }
        $SessionId = [guid]::NewGuid().ToString()
        $SliceCount = 0

        do {
            $SearchSplat = @{
                StartDate      = $SliceStart
                EndDate        = $SliceEnd
                Operations     = $Operations
                SessionId      = $SessionId
                SessionCommand = 'ReturnLargeSet'
                ResultSize     = 5000
            }
            $Page = @(Search-UnifiedAuditLog @SearchSplat -ErrorAction Stop)
            foreach ($Record in $Page) {
                $SliceCount++
                if (-not $Seen.Add($Record.Identity)) { continue }
                $Data = $Record.AuditData | ConvertFrom-Json
                $Events.Add([PSCustomObject]@{
                        Time      = [datetime]$Record.CreationDate
                        User      = ([string]$Record.UserIds).ToLowerInvariant()
                        Operation = $Record.Operations
                        ClientIP  = $Data.PSObject.Properties['ClientIP']?.Value
                        SiteUrl   = $Data.PSObject.Properties['SiteUrl']?.Value
                        FileName  = $Data.PSObject.Properties['SourceFileName']?.Value
                        UserAgent = $Data.PSObject.Properties['UserAgent']?.Value
                        AppId     = ([string]$Data.PSObject.Properties['ApplicationId']?.Value).ToLowerInvariant()
                        AppName   = $Data.PSObject.Properties['ApplicationDisplayName']?.Value
                    })
            }
        } while ($Page.Count -gt 0)

        if ($SliceCount -ge 50000) {
            Write-Warning ('Slice {0:u} to {1:u} returned {2} records, the 50,000 search cap. Results may be incomplete.' -f $SliceStart, $SliceEnd, $SliceCount)
        }
        Write-Verbose ('Slice {0:u} to {1:u}: {2} records' -f $SliceStart, $SliceEnd, $SliceCount)
        $SliceStart = $SliceEnd
    }

    $Events.ToArray()
}

function Test-OwnOneDriveSync {
    <#
    .SYNOPSIS
        Returns $true when an event is a sync of the user's own OneDrive.

    .DESCRIPTION
        Compares the user's UPN to the /personal/<name>/ part of SiteUrl after removing every
        character that is not a letter or digit, so alk.smith@x.com matches alk_smith_x_com.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][PSCustomObject]$AuditEvent
    )

    if ($AuditEvent.Operation -ne 'FileSyncDownloadedFull') { return $false }
    if ($AuditEvent.SiteUrl -notmatch '/personal/([^/]+)') { return $false }

    $SiteOwner = $Matches[1] -replace '[^A-Za-z0-9]', ''
    $UserKey = $AuditEvent.User -replace '[^A-Za-z0-9]', ''
    $SiteOwner -eq $UserKey
}

function Find-DownloadSpike {
    <#
    .SYNOPSIS
        Finds each user's busiest sliding window and returns users at or above the threshold.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][PSCustomObject[]]$AuditEvent,
        [Parameter(Mandatory)][int]$Threshold,
        [Parameter(Mandatory)][int]$WindowMinutes,
        [string[]]$AllowedAppId = @()
    )

    $AllowedSet = @($AllowedAppId | ForEach-Object { $_.ToLowerInvariant() })
    $Window = [timespan]::FromMinutes($WindowMinutes)
    $Results = [System.Collections.Generic.List[PSCustomObject]]::new()

    foreach ($Group in ($AuditEvent | Group-Object -Property User)) {
        $Sorted = @($Group.Group | Sort-Object -Property Time)
        $Left = 0
        $BestCount = 0
        $BestLeft = 0
        $BestRight = 0

        for ($Right = 0; $Right -lt $Sorted.Count; $Right++) {
            while (($Sorted[$Right].Time - $Sorted[$Left].Time) -gt $Window) { $Left++ }
            $Count = $Right - $Left + 1
            if ($Count -gt $BestCount) {
                $BestCount = $Count
                $BestLeft = $Left
                $BestRight = $Right
            }
        }

        if ($BestCount -lt $Threshold) { continue }

        $InWindow = $Sorted[$BestLeft..$BestRight]
        $TopSite = $InWindow | Group-Object -Property SiteUrl | Sort-Object -Property Count -Descending | Select-Object -First 1
        $NotAllowed = @($InWindow | Where-Object { $_.AppId -notin $AllowedSet })
        $Classification = if ($AllowedSet.Count -gt 0 -and $NotAllowed.Count -eq 0) { 'AllowedApp' } else { 'Review' }
        $AppSummary = ($InWindow | Group-Object -Property AppName | Sort-Object -Property Count -Descending |
                ForEach-Object { '{0}={1}' -f $(if ([string]::IsNullOrEmpty($_.Name)) { '(none)' } else { $_.Name }), $_.Count }) -join '; '
        $Results.Add([PSCustomObject]@{
                Classification = $Classification
                User          = $Group.Name
                WindowStart   = $InWindow[0].Time.ToString('u')
                WindowEnd     = $InWindow[-1].Time.ToString('u')
                Events        = $BestCount
                DistinctFiles = @($InWindow | Select-Object -ExpandProperty FileName -Unique).Count
                DistinctSites = @($InWindow | Select-Object -ExpandProperty SiteUrl -Unique).Count
                TopSite       = $TopSite.Name
                Operations    = (($InWindow | Group-Object -Property Operation | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count }) -join '; ')
                Apps          = $AppSummary
                SourceIPs     = (($InWindow | Select-Object -ExpandProperty ClientIP -Unique | Select-Object -First 5) -join '; ')
                UserAgents    = (($InWindow | Select-Object -ExpandProperty UserAgent -Unique | Select-Object -First 3) -join ' | ')
            })
    }

    $Results | Sort-Object -Property @{ Expression = { $_.Classification -eq 'Review' }; Descending = $true }, @{ Expression = 'Events'; Descending = $true }
}
function Get-SpikeState {
    <#
    .SYNOPSIS
        Reads previously reported spikes from the state file, dropping entries older than 7 days.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    param(
        [Parameter(Mandatory)][string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    $Cutoff = (Get-Date).ToUniversalTime().AddDays(-7)
    $Entries = @(Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json)
    @($Entries | Where-Object { $null -ne $_ -and [datetime]$_.ReportedAt -ge $Cutoff })
}

function Select-NewSpike {
    <#
    .SYNOPSIS
        Returns only spikes not already reported, adding a Status of New or Escalated.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][PSCustomObject[]]$Spike,
        [Parameter(Mandatory)][AllowEmptyCollection()][PSCustomObject[]]$KnownSpike,
        [Parameter(Mandatory)][int]$WindowMinutes
    )

    $Pad = [timespan]::FromMinutes($WindowMinutes)
    $Style = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    $Culture = [System.Globalization.CultureInfo]::InvariantCulture

    foreach ($Item in $Spike) {
        $Start = [datetime]::Parse($Item.WindowStart, $Culture, $Style)
        $End = [datetime]::Parse($Item.WindowEnd, $Culture, $Style)

        $Overlap = @($KnownSpike | Where-Object {
                $_.User -eq $Item.User -and
                $Start -le ([datetime]::Parse($_.WindowEnd, $Culture, $Style) + $Pad) -and
                $End -ge ([datetime]::Parse($_.WindowStart, $Culture, $Style) - $Pad)
            })

        if ($Overlap.Count -eq 0) { $Status = 'New' }
        elseif ($Item.Events -ge (2 * ($Overlap | Measure-Object -Property Events -Maximum).Maximum)) { $Status = 'Escalated' }
        else { continue }

        $Item | Select-Object -Property @{ Name = 'Status'; Expression = { $Status } }, *
    }
}

function Save-SpikeState {
    <#
    .SYNOPSIS
        Writes the known spikes to the state file (temp file, then move).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyCollection()][PSCustomObject[]]$Entry
    )

    if (-not $PSCmdlet.ShouldProcess($Path, 'Write spike state')) { return }
    $Dir = Split-Path -Path $Path -Parent
    if (-not (Test-Path -LiteralPath $Dir)) { $null = New-Item -Path $Dir -ItemType Directory -ErrorAction Stop }
    $Temp = '{0}.tmp' -f $Path
    ConvertTo-Json -InputObject @($Entry) -Depth 3 | Set-Content -LiteralPath $Temp -Encoding UTF8 -ErrorAction Stop
    Move-Item -LiteralPath $Temp -Destination $Path -Force -ErrorAction Stop
}
#endregion Functions

#region Main
$Cert = Get-ChildItem -Path Cert:\CurrentUser\My, Cert:\LocalMachine\My |
    Where-Object { $_.Thumbprint -eq $CertificateThumbprint -and $_.HasPrivateKey } |
    Select-Object -First 1
if ($null -eq $Cert) { throw "Certificate $CertificateThumbprint with a private key was not found in the local stores." }

$EndDate = (Get-Date).ToUniversalTime()
$StartDate = $EndDate.AddMinutes(-$LookbackMinutes)
Write-Verbose ('Searching {0:u} to {1:u} (UTC). Window {2} min, threshold {3}.' -f $StartDate, $EndDate, $WindowMinutes, $Threshold)

try {
    $ConnectSplat = @{
        AppId                 = $AppId.ToString()
        CertificateThumbprint = $CertificateThumbprint
        Organization          = $Organization
        ShowBanner            = $false
        ErrorAction           = 'Stop'
    }
    Connect-ExchangeOnline @ConnectSplat

    $AuditEvents = Get-DownloadAuditEvent -StartDate $StartDate -EndDate $EndDate -Operations $Operations
}
finally {
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
}

$ExcludeSet = $ExcludeUser | ForEach-Object { $_.ToLowerInvariant() }
$AuditEvents = @($AuditEvents | Where-Object { $_.User -notin $ExcludeSet })
if (-not $IncludeOwnOneDriveSync) {
    $Before = $AuditEvents.Count
    $AuditEvents = @($AuditEvents | Where-Object { -not (Test-OwnOneDriveSync -AuditEvent $_) })
    Write-Verbose ('Ignored {0} own-OneDrive sync events.' -f ($Before - $AuditEvents.Count))
}
Write-Verbose ('{0} download events after exclusions.' -f $AuditEvents.Count)

$Spikes = @(Find-DownloadSpike -AuditEvent $AuditEvents -Threshold $Threshold -WindowMinutes $WindowMinutes -AllowedAppId $AllowedAppId)

if (-not $IgnoreState) {
    $Known = @(Get-SpikeState -Path $StatePath)
    $Found = $Spikes.Count
    $Spikes = @(Select-NewSpike -Spike $Spikes -KnownSpike $Known -WindowMinutes $WindowMinutes)
    Write-Verbose ('{0} spike(s) found, {1} already reported, {2} to report.' -f $Found, ($Found - $Spikes.Count), $Spikes.Count)

    if ($Spikes.Count -gt 0) {
        $Now = (Get-Date).ToUniversalTime().ToString('o')
        $Added = $Spikes | ForEach-Object {
            [PSCustomObject]@{ User = $_.User; WindowStart = $_.WindowStart; WindowEnd = $_.WindowEnd; Events = $_.Events; ReportedAt = $Now }
        }
        Save-SpikeState -Path $StatePath -Entry (@($Known) + @($Added))
    }
}

if ($Spikes.Count -gt 0) {
    $Spikes | Export-Csv -Path $OutputPath -Encoding UTF8
    Write-Verbose "Report written to $OutputPath"
}
else {
    Write-Verbose 'No users at or above the threshold.'
}

$Spikes
#endregion Main







