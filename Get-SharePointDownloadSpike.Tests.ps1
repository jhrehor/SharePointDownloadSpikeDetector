#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

<#
.SYNOPSIS
    Pester tests for Get-SharePointDownloadSpike.ps1.

.DESCRIPTION
    The script has mandatory parameters and a main block that signs in, so it cannot be
    dot-sourced. BeforeAll loads only its function definitions through the parser. No test
    contacts Microsoft 365.

.EXAMPLE
    Invoke-Pester -Path .\Get-SharePointDownloadSpike.Tests.ps1 -Output Detailed
#>

BeforeAll {
    Set-StrictMode -Version Latest

    $ScriptPath = Join-Path -Path $PSScriptRoot -ChildPath 'Get-SharePointDownloadSpike.ps1'
    $Ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$null, [ref]$null)
    $Functions = $Ast.FindAll({ param($Node) $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
    foreach ($Function in $Functions) {
        . ([scriptblock]::Create($Function.Extent.Text))
    }

    # Stub so Mock has a command to replace; the real one lives in ExchangeOnlineManagement.
    function Search-UnifiedAuditLog { param($StartDate, $EndDate, $Operations, $SessionId, $SessionCommand, $ResultSize) }

    function New-TestEvent {
        param(
            [string]$User = 'a@x.com',
            [datetime]$Time = [datetime]'2026-12-17 10:00:00',
            [string]$Operation = 'FileDownloaded',
            [string]$SiteUrl = 'https://t.sharepoint.com/sites/s1',
            [string]$AppId = '',
            [string]$AppName = '',
            [string]$FileName = 'f.docx'
        )
        [PSCustomObject]@{
            Time      = $Time
            User      = $User
            Operation = $Operation
            ClientIP  = '1.1.1.1'
            SiteUrl   = $SiteUrl
            FileName  = $FileName
            UserAgent = 'ua'
            AppId     = $AppId
            AppName   = $AppName
        }
    }

    function New-TestBurst {
        param([string]$User, [int]$Count, [int]$SecondsApart, [datetime]$Start = [datetime]'2026-12-17 10:00:00', [string]$AppId = '', [string]$AppName = '', [string]$Operation = 'FileDownloaded')
        foreach ($Index in 0..($Count - 1)) {
            New-TestEvent -User $User -Time $Start.AddSeconds($Index * $SecondsApart) -FileName "f$Index" -AppId $AppId -AppName $AppName -Operation $Operation
        }
    }
}

Describe 'Find-DownloadSpike' {
    It 'flags a user at or above the threshold inside the window' {
        $Events = New-TestBurst -User 'a@x.com' -Count 100 -SecondsApart 5
        $Result = @(Find-DownloadSpike -AuditEvent $Events -Threshold 100 -WindowMinutes 15)
        $Result.Count | Should -Be 1
        $Result[0].User | Should -Be 'a@x.com'
        $Result[0].Events | Should -Be 100
    }

    It 'does not flag a user one event under the threshold' {
        $Events = New-TestBurst -User 'a@x.com' -Count 99 -SecondsApart 5
        @(Find-DownloadSpike -AuditEvent $Events -Threshold 100 -WindowMinutes 15).Count | Should -Be 0
    }

    It 'does not flag events spread wider than the window' {
        # 150 events 24 seconds apart is about 60 minutes, so a 15-minute window holds about 38.
        $Events = New-TestBurst -User 'c@x.com' -Count 150 -SecondsApart 24
        @(Find-DownloadSpike -AuditEvent $Events -Threshold 100 -WindowMinutes 15).Count | Should -Be 0
    }

    It 'finds the busiest window when activity is not at the start' {
        $Quiet = New-TestBurst -User 'a@x.com' -Count 10 -SecondsApart 600 -Start ([datetime]'2026-12-17 08:00:00')
        $Burst = New-TestBurst -User 'a@x.com' -Count 120 -SecondsApart 2 -Start ([datetime]'2026-12-17 12:00:00')
        $Result = @(Find-DownloadSpike -AuditEvent (@($Quiet) + @($Burst)) -Threshold 100 -WindowMinutes 15)
        $Result.Count | Should -Be 1
        $Result[0].Events | Should -Be 120
        $Result[0].WindowStart | Should -BeLike '2026-12-17 12:0*'
    }

    It 'handles several users and sorts Review before AllowedApp' {
        $AppId = 'd5bf57db-b2b6-4c6c-a4cd-c597cb171280'
        $Allowed = New-TestBurst -User 'chat@x.com' -Count 200 -SecondsApart 2 -AppId $AppId -AppName 'ChatHEC'
        $Human = New-TestBurst -User 'human@x.com' -Count 110 -SecondsApart 2
        $Result = @(Find-DownloadSpike -AuditEvent (@($Allowed) + @($Human)) -Threshold 100 -WindowMinutes 15 -AllowedAppId $AppId)
        $Result.Count | Should -Be 2
        $Result[0].User | Should -Be 'human@x.com'
        $Result[0].Classification | Should -Be 'Review'
        $Result[1].Classification | Should -Be 'AllowedApp'
    }

    It 'classifies a window with any non-allowed event as Review' {
        $AppId = 'd5bf57db-b2b6-4c6c-a4cd-c597cb171280'
        $Mixed = @(New-TestBurst -User 'm@x.com' -Count 120 -SecondsApart 2 -AppId $AppId -AppName 'ChatHEC') +
        @(New-TestBurst -User 'm@x.com' -Count 3 -SecondsApart 2 -Start ([datetime]'2026-12-17 10:00:01'))
        $Result = @(Find-DownloadSpike -AuditEvent $Mixed -Threshold 100 -WindowMinutes 15 -AllowedAppId $AppId)
        $Result[0].Classification | Should -Be 'Review'
    }

    It 'treats every spike as Review when no allowlist is given' {
        $Events = New-TestBurst -User 'a@x.com' -Count 120 -SecondsApart 2 -AppId 'abc' -AppName 'X'
        (Find-DownloadSpike -AuditEvent $Events -Threshold 100 -WindowMinutes 15).Classification | Should -Be 'Review'
    }

    It 'matches the allowlist case-insensitively' {
        $Events = New-TestBurst -User 'a@x.com' -Count 120 -SecondsApart 2 -AppId 'abcdef01-0000-0000-0000-000000000000' -AppName 'X'
        $Result = Find-DownloadSpike -AuditEvent $Events -Threshold 100 -WindowMinutes 15 -AllowedAppId 'ABCDEF01-0000-0000-0000-000000000000'
        $Result.Classification | Should -Be 'AllowedApp'
    }

    It 'returns nothing for empty input' {
        @(Find-DownloadSpike -AuditEvent @() -Threshold 100 -WindowMinutes 15).Count | Should -Be 0
    }

    It 'does not count one user events toward another' {
        $A = New-TestBurst -User 'a@x.com' -Count 60 -SecondsApart 2
        $B = New-TestBurst -User 'b@x.com' -Count 60 -SecondsApart 2
        @(Find-DownloadSpike -AuditEvent (@($A) + @($B)) -Threshold 100 -WindowMinutes 15).Count | Should -Be 0
    }
}

Describe 'Test-OwnOneDriveSync' {
    BeforeAll { $Own = 'https://t-my.sharepoint.com/personal/brad_domning_hilcorp_com/' }

    It 'is true for a sync of the user''s own OneDrive' {
        $Event = New-TestEvent -User 'brad.domning@hilcorp.com' -Operation 'FileSyncDownloadedFull' -SiteUrl $Own
        Test-OwnOneDriveSync -AuditEvent $Event | Should -BeTrue
    }

    It 'is false for a browser download from the user''s own OneDrive' {
        $Event = New-TestEvent -User 'brad.domning@hilcorp.com' -Operation 'FileDownloaded' -SiteUrl $Own
        Test-OwnOneDriveSync -AuditEvent $Event | Should -BeFalse
    }

    It 'is false for a sync of someone else''s OneDrive' {
        $Event = New-TestEvent -User 'x.y@hilcorp.com' -Operation 'FileSyncDownloadedFull' -SiteUrl $Own
        Test-OwnOneDriveSync -AuditEvent $Event | Should -BeFalse
    }

    It 'is false for a team site' {
        $Event = New-TestEvent -User 'x.y@hilcorp.com' -Operation 'FileSyncDownloadedFull' -SiteUrl 'https://t.sharepoint.com/sites/Liberty/'
        Test-OwnOneDriveSync -AuditEvent $Event | Should -BeFalse
    }

    It 'is false when the site URL is missing' {
        $Event = New-TestEvent -User 'x.y@hilcorp.com' -Operation 'FileSyncDownloadedFull' -SiteUrl ''
        Test-OwnOneDriveSync -AuditEvent $Event | Should -BeFalse
    }
}

Describe 'Select-NewSpike' {
    BeforeAll {
        function New-Spike { param($User, $Start, $End, $Events) [PSCustomObject]@{ User = $User; WindowStart = $Start; WindowEnd = $End; Events = $Events } }
        $Known = @(New-Spike 'a@x.com' '2026-12-17 10:00:00Z' '2026-12-17 10:10:00Z' 120)
    }

    It 'reports everything as New when nothing is known' {
        $Spike = New-Spike 'a@x.com' '2026-12-17 10:00:00Z' '2026-12-17 10:10:00Z' 120
        $Result = @(Select-NewSpike -Spike $Spike -KnownSpike @() -WindowMinutes 15)
        $Result.Count | Should -Be 1
        $Result[0].Status | Should -Be 'New'
    }

    It 'suppresses the same spike when its window has shifted' {
        $Spike = New-Spike 'a@x.com' '2026-12-17 10:02:00Z' '2026-12-17 10:12:00Z' 130
        @(Select-NewSpike -Spike $Spike -KnownSpike $Known -WindowMinutes 15).Count | Should -Be 0
    }

    It 'marks a repeat at double the count or more as Escalated' {
        $Spike = New-Spike 'a@x.com' '2026-12-17 10:05:00Z' '2026-12-17 10:15:00Z' 240
        (Select-NewSpike -Spike $Spike -KnownSpike $Known -WindowMinutes 15).Status | Should -Be 'Escalated'
    }

    It 'does not escalate just under double' {
        $Spike = New-Spike 'a@x.com' '2026-12-17 10:05:00Z' '2026-12-17 10:15:00Z' 239
        @(Select-NewSpike -Spike $Spike -KnownSpike $Known -WindowMinutes 15).Count | Should -Be 0
    }

    It 'reports a later, separate spike for the same user as New' {
        $Spike = New-Spike 'a@x.com' '2026-12-17 14:00:00Z' '2026-12-17 14:09:00Z' 110
        (Select-NewSpike -Spike $Spike -KnownSpike $Known -WindowMinutes 15).Status | Should -Be 'New'
    }

    It 'reports the same time window for a different user as New' {
        $Spike = New-Spike 'b@x.com' '2026-12-17 10:02:00Z' '2026-12-17 10:12:00Z' 105
        (Select-NewSpike -Spike $Spike -KnownSpike $Known -WindowMinutes 15).Status | Should -Be 'New'
    }

    It 'returns nothing for empty input' {
        @(Select-NewSpike -Spike @() -KnownSpike $Known -WindowMinutes 15).Count | Should -Be 0
    }

    It 'puts Status first and keeps the original properties' {
        $Spike = New-Spike 'b@x.com' '2026-12-17 10:02:00Z' '2026-12-17 10:12:00Z' 105
        $Result = Select-NewSpike -Spike $Spike -KnownSpike @() -WindowMinutes 15
        $Result.PSObject.Properties.Name[0] | Should -Be 'Status'
        $Result.Events | Should -Be 105
    }
}

Describe 'Get-SpikeState and Save-SpikeState' {
    BeforeAll {
        $Path = Join-Path -Path $TestDrive -ChildPath 'sub\state.json'
        function New-Entry { param($User, [datetime]$ReportedAt) [PSCustomObject]@{ User = $User; WindowStart = '2026-12-17 10:00:00Z'; WindowEnd = '2026-12-17 10:10:00Z'; Events = 120; ReportedAt = $ReportedAt.ToUniversalTime().ToString('o') } }
    }

    It 'returns an empty set when the file does not exist' {
        @(Get-SpikeState -Path (Join-Path -Path $TestDrive -ChildPath 'missing.json')).Count | Should -Be 0
    }

    It 'creates the folder and round-trips an entry' {
        Save-SpikeState -Path $Path -Entry @(New-Entry 'a@x.com' (Get-Date))
        Test-Path -LiteralPath $Path | Should -BeTrue
        $Loaded = @(Get-SpikeState -Path $Path)
        $Loaded.Count | Should -Be 1
        $Loaded[0].User | Should -Be 'a@x.com'
    }

    It 'leaves no temp file behind' {
        Test-Path -LiteralPath ('{0}.tmp' -f $Path) | Should -BeFalse
    }

    It 'drops entries older than 7 days when reading' {
        Save-SpikeState -Path $Path -Entry @((New-Entry 'old@x.com' (Get-Date).AddDays(-9)), (New-Entry 'new@x.com' (Get-Date)))
        $Loaded = @(Get-SpikeState -Path $Path)
        $Loaded.Count | Should -Be 1
        $Loaded[0].User | Should -Be 'new@x.com'
    }

    It 'does not write the file under -WhatIf' {
        $Other = Join-Path -Path $TestDrive -ChildPath 'whatif.json'
        Save-SpikeState -Path $Other -Entry @(New-Entry 'a@x.com' (Get-Date)) -WhatIf
        Test-Path -LiteralPath $Other | Should -BeFalse
    }

    It 'writes an empty list that reads back as empty' {
        Save-SpikeState -Path $Path -Entry @()
        @(Get-SpikeState -Path $Path).Count | Should -Be 0
    }
}

Describe 'Get-DownloadAuditEvent' {
    BeforeAll {
        function New-Record {
            param([string]$Identity, [string]$User = 'a@x.com', [string]$Operation = 'FileDownloaded', [hashtable]$Data = @{ ClientIP = '1.1.1.1'; SiteUrl = 'https://t/s'; SourceFileName = 'f.docx'; UserAgent = 'ua'; ApplicationId = 'APP-1'; ApplicationDisplayName = 'App One' })
            [PSCustomObject]@{
                Identity     = $Identity
                UserIds      = $User
                Operations   = $Operation
                CreationDate = [datetime]'2026-12-17 10:00:00'
                AuditData    = ($Data | ConvertTo-Json -Compress)
            }
        }
    }

    BeforeEach {
        $script:Calls = 0
        Mock Search-UnifiedAuditLog {
            $script:Calls++
            if ($script:Calls -eq 1) { New-Record -Identity 'r1'; New-Record -Identity 'r2' }
            elseif ($script:Calls -eq 2) { New-Record -Identity 'r2' }   # duplicate across pages
        }
    }

    It 'pages until an empty page and removes duplicate records' {
        $Result = @(Get-DownloadAuditEvent -StartDate ([datetime]'2026-12-17 10:00:00') -EndDate ([datetime]'2026-12-17 10:20:00') -Operations 'FileDownloaded')
        $Result.Count | Should -Be 2
        Should -Invoke Search-UnifiedAuditLog -Times 3 -Exactly
    }

    It 'lowercases the user and parses audit fields including the app' {
        $Result = @(Get-DownloadAuditEvent -StartDate ([datetime]'2026-12-17 10:00:00') -EndDate ([datetime]'2026-12-17 10:20:00') -Operations 'FileDownloaded')
        $Result[0].User | Should -Be 'a@x.com'
        $Result[0].AppId | Should -Be 'app-1'
        $Result[0].AppName | Should -Be 'App One'
        $Result[0].FileName | Should -Be 'f.docx'
    }

    It 'tolerates audit records that omit optional fields under strict mode' {
        Mock Search-UnifiedAuditLog {
            $script:Calls++
            if ($script:Calls -eq 1) { New-Record -Identity 'sparse' -Data @{ ClientIP = '1.1.1.1' } }
        }
        $Result = @(Get-DownloadAuditEvent -StartDate ([datetime]'2026-12-17 10:00:00') -EndDate ([datetime]'2026-12-17 10:20:00') -Operations 'FileDownloaded')
        $Result.Count | Should -Be 1
        $Result[0].UserAgent | Should -BeNullOrEmpty
        $Result[0].AppId | Should -Be ''
    }

    It 'splits a long range into slices' {
        Mock Search-UnifiedAuditLog { }
        $null = Get-DownloadAuditEvent -StartDate ([datetime]'2026-12-17 10:00:00') -EndDate ([datetime]'2026-12-17 12:00:00') -Operations 'FileDownloaded' -SliceMinutes 30
        Should -Invoke Search-UnifiedAuditLog -Times 4 -Exactly
    }
}

