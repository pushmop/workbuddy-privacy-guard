# Discovery.ps1 - Fast, deterministic WorkBuddy install, SDK, cache, and log discovery.

Set-StrictMode -Version Latest

function Get-RegistryInstallRoots {
    [CmdletBinding()]
    param()

    $roots = [System.Collections.Generic.List[string]]::new()
    $regPaths = @(
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    foreach ($regPath in $regPaths) {
        $entries = @(Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue)
        foreach ($entry in $entries) {
            $name = if ($entry.PSObject.Properties['DisplayName']) { [string]$entry.DisplayName } else { '' }
            if ($name -notmatch 'WorkBuddy') {
                continue
            }
            if ($entry.PSObject.Properties['InstallLocation']) {
                $loc = [string]$entry.InstallLocation
                if (-not [string]::IsNullOrWhiteSpace($loc)) {
                    $roots.Add($loc.Trim().TrimEnd('\'))
                }
            }
            if ($entry.PSObject.Properties['DisplayIcon']) {
                $icon = ([string]$entry.DisplayIcon) -replace ',\d+$', ''
                $icon = $icon.Trim().Trim('"')
                if ($icon -match '\\WorkBuddy\.exe$') {
                    $roots.Add((Split-Path -Path $icon -Parent).TrimEnd('\'))
                }
            }
        }
    }
    return @($roots)
}

function Get-CandidateInstallRoots {
    [CmdletBinding()]
    param(
        [string[]]$ExplicitPaths = @()
    )

    $candidates = [System.Collections.Generic.HashSet[string]]([System.StringComparer]::OrdinalIgnoreCase)

    if ($ExplicitPaths -and $ExplicitPaths.Count -gt 0) {
        foreach ($p in $ExplicitPaths) {
            if (-not [string]::IsNullOrWhiteSpace($p)) {
                $resolved = $p.Trim().TrimEnd('\')
                if (Test-Path -LiteralPath $resolved -PathType Container) {
                    $null = $candidates.Add($resolved)
                }
            }
        }
        return @($candidates | Sort-Object)
    }

    foreach ($r in (Get-RegistryInstallRoots)) {
        if (Test-Path -LiteralPath $r -PathType Container) {
            $null = $candidates.Add($r)
        }
    }

    if ($env:LOCALAPPDATA) {
        foreach ($rel in @('WorkBuddy', 'Programs\WorkBuddy')) {
            $p = Join-Path $env:LOCALAPPDATA $rel
            if (Test-Path -LiteralPath $p -PathType Container) {
                $null = $candidates.Add($p.TrimEnd('\'))
            }
        }
    }

    $drives = @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)
    foreach ($drive in $drives) {
        if ([string]::IsNullOrWhiteSpace($drive.Root) -or $drive.Root.Length -gt 3) {
            continue
        }
        foreach ($rel in @('WorkBuddy', 'Program Files\WorkBuddy', 'Program Files (x86)\WorkBuddy')) {
            $p = Join-Path $drive.Root $rel
            if (Test-Path -LiteralPath $p -PathType Container) {
                $null = $candidates.Add($p.TrimEnd('\'))
            }
        }
    }

    return @($candidates | Sort-Object)
}

function Get-SafeFileHash {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    try {
        $hashObj = Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop
        return $hashObj.Hash.ToLowerInvariant().Substring(0, 16)
    } catch [System.UnauthorizedAccessException] {
        return '<protected>'
    } catch {
        if ($_.Exception.Message -match 'Access to the path|denied') {
            return '<protected>'
        }
        return '<unreadable>'
    }
}

function Get-FileSizeSafe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    try {
        return (Get-Item -LiteralPath $Path -ErrorAction Stop).Length
    } catch {
        return -1
    }
}

function Find-TargetBinariesUnderRoot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$InstallRoot,
        [Parameter(Mandatory = $true)]
        [psobject]$Config
    )

    $results = [System.Collections.Generic.List[psobject]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]([System.StringComparer]::OrdinalIgnoreCase)

    $relativeSubPaths = @(
        'resources\app.asar.unpacked\native\turing-sdk\build\Release\turing_sdk.node',
        'resources\app.asar.unpacked\native\turing-sdk\build\Release\TuringShieldSDK.dll',
        'resources\app.asar.unpacked\node_modules\@tencent\qimei-node\build\Release\qimei.dll',
        'resources\app.asar.unpacked\node_modules\@tencent\qimei-node\build\Release\qimei.node',
        'resources\app.asar.unpacked\node_modules\@tencent\qimei-node\src\win\qimei.dll',
        'resources\qimei.dll'
    )

    $scanBases = [System.Collections.Generic.List[string]]::new()
    $scanBases.Add($InstallRoot)
    $versionsDir = Join-Path $InstallRoot 'versions'
    if (Test-Path -LiteralPath $versionsDir -PathType Container) {
        $verDirs = @(Get-ChildItem -LiteralPath $versionsDir -Directory -ErrorAction SilentlyContinue)
        foreach ($vd in $verDirs) {
            $scanBases.Add($vd.FullName)
        }
    }

    foreach ($base in $scanBases) {
        $versionLabel = if ($base -eq $InstallRoot) {
            'root'
        } else {
            Split-Path -Path $base -Leaf
        }
        foreach ($rel in $relativeSubPaths) {
            $full = Join-Path $base $rel
            if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
                continue
            }
            if (-not $seen.Add($full)) {
                continue
            }
            $isProtected = Test-EveryoneDenyAcl -Path $full -SidRaw $Config.EveryoneSidRaw -TargetType 'File'
            $results.Add([PSCustomObject]@{
                InstallRoot = $InstallRoot
                Version     = $versionLabel
                Name        = (Split-Path -Path $full -Leaf)
                Path        = $full
                SizeBytes   = (Get-FileSizeSafe -Path $full)
                Sha256Short = if ($isProtected) { '<protected>' } else { (Get-SafeFileHash -Path $full) }
                Status      = if ($isProtected) { 'PROTECTED' } else { 'ACTIVE' }
            })
        }
    }

    return @($results)
}

function Get-ArtifactDirReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Config
    )

    $reports = [System.Collections.Generic.List[psobject]]::new()
    foreach ($spec in $Config.ArtifactDirs) {
        if ([string]::IsNullOrWhiteSpace($spec.Path) -or -not (Test-Path -LiteralPath $spec.Path -PathType Container)) {
            $reports.Add([PSCustomObject]@{
                Name        = $spec.Name
                Path        = $spec.Path
                Exists      = $false
                FileCount   = 0
                LatestUtc   = $null
                Locked      = $false
                SharedRisk  = $spec.SharedRisk
                OptInOnly   = $spec.OptInOnly
                Description = $spec.Description
            })
            continue
        }

        $files = @(Get-ChildItem -LiteralPath $spec.Path -File -Recurse -ErrorAction SilentlyContinue)
        $latest = $null
        if ($files.Count -gt 0) {
            $latest = ($files | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1).LastWriteTimeUtc.ToString('o')
        }
        $locked = Test-EveryoneDenyAcl -Path $spec.Path -SidRaw $Config.EveryoneSidRaw -TargetType 'Directory'
        $reports.Add([PSCustomObject]@{
            Name        = $spec.Name
            Path        = $spec.Path
            Exists      = $true
            FileCount   = $files.Count
            LatestUtc   = $latest
            Locked      = $locked
            SharedRisk  = $spec.SharedRisk
            OptInOnly   = $spec.OptInOnly
            Description = $spec.Description
        })
    }
    return @($reports)
}

function Get-CoexistingTencentApps {
    [CmdletBinding()]
    param()

    $found = [System.Collections.Generic.HashSet[string]]([System.StringComparer]::OrdinalIgnoreCase)
    $drives = @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)
    $knownRelPaths = @(
        @{ Label = 'QQLive'; Rel = 'Program Files\QQLive\qimei.dll' },
        @{ Label = 'QQLive'; Rel = 'Program Files (x86)\QQLive\qimei.dll' },
        @{ Label = 'QQ';     Rel = 'Program Files\Tencent\QQNT\QQ.exe' },
        @{ Label = 'QQ';     Rel = 'Program Files (x86)\Tencent\QQ\Bin\QQ.exe' },
        @{ Label = 'WeChat'; Rel = 'Program Files\Tencent\WeChat\WeChat.exe' },
        @{ Label = 'WeChat'; Rel = 'Program Files\Tencent\Weixin\Weixin.exe' }
    )

    foreach ($drive in $drives) {
        if ([string]::IsNullOrWhiteSpace($drive.Root) -or $drive.Root.Length -gt 3) {
            continue
        }
        foreach ($item in $knownRelPaths) {
            $full = Join-Path $drive.Root $item.Rel
            if (Test-Path -LiteralPath $full -PathType Leaf) {
                $null = $found.Add("$($item.Label) ($full)")
            }
        }
    }
    return @($found | Sort-Object)
}

function Get-TelemetryLogStats {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$LogPath
    )

    $stats = [PSCustomObject]@{
        LogPath               = $LogPath
        Exists                = $false
        TuringRefreshTotal    = 0
        TuringRefreshLast24h  = 0
        TuringDisabledTotal   = 0
        QimeiHitsTotal        = 0
        QimeiLast24h          = 0
        LastTuringEventUtc    = $null
        LastQimeiEventUtc     = $null
    }

    if ([string]::IsNullOrWhiteSpace($LogPath) -or -not (Test-Path -LiteralPath $LogPath -PathType Leaf)) {
        return $stats
    }

    $stats.Exists = $true
    $cutoff = [DateTime]::UtcNow.AddHours(-24)
    $reader = $null
    try {
        $fs = [System.IO.File]::Open($LogPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $reader = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
        while (-not $reader.EndOfStream) {
            $line = $reader.ReadLine()
            if ([string]::IsNullOrEmpty($line)) {
                continue
            }

            $isTuringRefresh = ($line -match 'device token refresh ready|device token ready')
            $isTuringDisabled = ($line -match 'Turing SDK native binding unavailable|turing-sdk.*unavailable|turing.*not supported')
            $isQimei = ($line -match '\[QimeiDetector\]|\[QimeiFork\]|qimei36')

            if (-not ($isTuringRefresh -or $isTuringDisabled -or $isQimei)) {
                continue
            }

            $tsUtc = $null
            if ($line -match '"timestamp"\s*:\s*"([^"]+)"') {
                $parsed = [DateTime]::MinValue
                if ([DateTime]::TryParse($Matches[1], [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$parsed)) {
                    $tsUtc = $parsed
                }
            }

            if ($isTuringRefresh) {
                $stats.TuringRefreshTotal++
                if ($tsUtc -and $tsUtc -ge $cutoff) { $stats.TuringRefreshLast24h++ }
                if ($tsUtc) { $stats.LastTuringEventUtc = $tsUtc.ToString('o') }
            }
            if ($isTuringDisabled) {
                $stats.TuringDisabledTotal++
            }
            if ($isQimei) {
                $stats.QimeiHitsTotal++
                if ($tsUtc -and $tsUtc -ge $cutoff) { $stats.QimeiLast24h++ }
                if ($tsUtc) { $stats.LastQimeiEventUtc = $tsUtc.ToString('o') }
            }
        }
    } finally {
        if ($reader) { $reader.Dispose() }
    }

    return $stats
}

function Invoke-WorkBuddyAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Config,
        [string[]]$InstallPaths = @(),
        [string]$HostsPath = '',
        [string]$LogPath = ''
    )

    $effectiveHosts = if ([string]::IsNullOrWhiteSpace($HostsPath)) { Get-DefaultHostsPath } else { $HostsPath }
    $effectiveLog = if ([string]::IsNullOrWhiteSpace($LogPath)) {
        if ($env:USERPROFILE) { Join-Path $env:USERPROFILE '.workbuddy\logs\main.log' } else { '' }
    } else {
        $LogPath
    }

    $roots = @(Get-CandidateInstallRoots -ExplicitPaths $InstallPaths)
    $binaries = [System.Collections.Generic.List[psobject]]::new()
    foreach ($root in $roots) {
        $found = @(Find-TargetBinariesUnderRoot -InstallRoot $root -Config $Config)
        foreach ($item in $found) {
            $binaries.Add($item)
        }
    }

    $lastLaunchVersion = $null
    if ($env:USERPROFILE) {
        $llPath = Join-Path $env:USERPROFILE '.workbuddy\last-launch.json'
        if (Test-Path -LiteralPath $llPath -PathType Leaf) {
            try {
                $ll = Get-Content -LiteralPath $llPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($ll.PSObject.Properties['version']) {
                    $lastLaunchVersion = [string]$ll.version
                }
            } catch {
                $lastLaunchVersion = '<unreadable>'
            }
        }
    }

    $activeCount = @($binaries | Where-Object { $_.Status -eq 'ACTIVE' }).Count
    $protectedCount = @($binaries | Where-Object { $_.Status -eq 'PROTECTED' }).Count

    return [PSCustomObject]@{
        Tool              = $Config.ToolName
        Version           = $Config.Version
        TimestampUtc      = [DateTime]::UtcNow.ToString('o')
        HostName          = $env:COMPUTERNAME
        IsAdmin           = (Test-IsAdministrator)
        LastLaunchVersion = $lastLaunchVersion
        InstallRoots      = $roots
        Binaries          = @($binaries)
        Summary           = [PSCustomObject]@{
            InstallCount   = $roots.Count
            BinaryTotal    = $binaries.Count
            ActiveCount    = $activeCount
            ProtectedCount = $protectedCount
        }
        ArtifactDirs      = @(Get-ArtifactDirReport -Config $Config)
        CoexistingTencent = @(Get-CoexistingTencentApps)
        LogStats          = (Get-TelemetryLogStats -LogPath $effectiveLog)
        HostsStatus       = (Test-HostsBlockActive -HostsPath $effectiveHosts -Config $Config)
        FirewallRule      = (Test-FirewallRulePresent -Config $Config)
    }
}
