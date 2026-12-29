<#
.SYNOPSIS
    workbuddy-privacy-guard - Zero-binary-modification privacy audit and NTFS ACL telemetry guard for WorkBuddy.

.DESCRIPTION
    Audits WorkBuddy desktop installs for embedded Tencent TuringShield / QIMEI fingerprint SDKs
    and applies reversible NTFS Deny ACLs (*S-1-1-0:(RX)) so WorkBuddy takes its native fail-open path
    without modifying any vendor binary bytes.

.EXAMPLE
    .\wb-guard.ps1 audit
    .\wb-guard.ps1 harden
    .\wb-guard.ps1 harden -AclOnly -SkipClean
    .\wb-guard.ps1 restore
    .\wb-guard.ps1 export-rules -OutputDir .\rules
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Command = 'audit',

    [string[]]$InstallPaths = @(),
    [string]$OutputDir = '',
    [string]$StateDir = '',
    [string]$HostsPath = '',
    [string]$LogPath = '',
    [switch]$AclOnly,
    [switch]$SkipNetwork,
    [switch]$SkipClean,
    [switch]$NoFirewall,
    [switch]$IncludeQimeiCache,
    [switch]$RemoveTask,
    [switch]$DryRun,
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
    # Non-interactive hosts may ignore console encoding assignment.
}

$scriptDir = Split-Path -Path $MyInvocation.MyCommand.Path -Parent
. (Join-Path $scriptDir 'src\win\Contracts.ps1')
. (Join-Path $scriptDir 'src\win\AclGuard.ps1')
. (Join-Path $scriptDir 'src\win\NetworkGuard.ps1')
. (Join-Path $scriptDir 'src\win\Discovery.ps1')
. (Join-Path $scriptDir 'src\win\TaskGuard.ps1')
. (Join-Path $scriptDir 'src\win\Reporter.ps1')

$config = Get-GuardConfig
$cmd = Assert-ValidCommand -Command $Command -ValidCommands $config.ValidCommands
$effectiveStateDir = if ([string]::IsNullOrWhiteSpace($StateDir)) { Get-DefaultStateDir } else { $StateDir }
$effectiveHostsPath = if ([string]::IsNullOrWhiteSpace($HostsPath)) { Get-DefaultHostsPath } else { $HostsPath }

function Invoke-HardenCommand {
    if (-not $DryRun) {
        Assert-IsAdministrator -Operation 'harden'
    }

    $audit = Invoke-WorkBuddyAudit -Config $config -InstallPaths $InstallPaths -HostsPath $effectiveHostsPath -LogPath $LogPath
    $state = Read-GuardState -StateDir $effectiveStateDir
    $protectedSet = [System.Collections.Generic.HashSet[string]]([System.StringComparer]::OrdinalIgnoreCase)
    $lockedSet = [System.Collections.Generic.HashSet[string]]([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $state.ProtectedFiles) { $null = $protectedSet.Add($p) }
    foreach ($d in $state.LockedDirs) { $null = $lockedSet.Add($d) }

    $fileResults = [System.Collections.Generic.List[psobject]]::new()
    foreach ($bin in $audit.Binaries) {
        $res = Protect-TargetFile -Path $bin.Path -Config $config -DryRun:$DryRun
        $fileResults.Add($res)
        if ($res.Ok -and -not $DryRun) {
            $null = $protectedSet.Add($bin.Path)
        }
    }

    $dirResults = [System.Collections.Generic.List[psobject]]::new()
    if (-not $AclOnly) {
        foreach ($spec in $config.ArtifactDirs) {
            if ($spec.OptInOnly -and -not $IncludeQimeiCache) {
                $dirResults.Add([PSCustomObject]@{ Path = $spec.Path; Action = 'SkippedSharedOptIn'; Removed = 0; Ok = $true; Detail = 'Use -IncludeQimeiCache to include shared QIMEI dir' })
                continue
            }
            if ([string]::IsNullOrWhiteSpace($spec.Path)) { continue }
            $res = Protect-ArtifactDir -Path $spec.Path -Config $config -SkipClean:$SkipClean -DryRun:$DryRun
            $dirResults.Add($res)
            if ($res.Ok -and -not $DryRun -and $res.Action -ne 'NotPresent') {
                $null = $lockedSet.Add($spec.Path)
            }
        }
    }

    $netResults = [System.Collections.Generic.List[psobject]]::new()
    if (-not $AclOnly -and -not $SkipNetwork) {
        $netResults.Add((Set-ManagedHostsBlock -HostsPath $effectiveHostsPath -Config $config -DryRun:$DryRun))
        if (-not $NoFirewall) {
            $netResults.Add((Set-TelemetryFirewallRule -Config $config -DryRun:$DryRun))
        }
    }

    if (-not $DryRun) {
        $null = Write-GuardState -StateDir $effectiveStateDir -ProtectedFiles @($protectedSet) -LockedDirs @($lockedSet)
    }

    $summary = [PSCustomObject]@{
        Command     = 'harden'
        DryRun      = [bool]$DryRun
        FileResults = @($fileResults)
        DirResults  = @($dirResults)
        NetResults  = @($netResults)
    }

    if ($Json) {
        $summary | ConvertTo-Json -Depth 6
        return
    }

    Write-Output ''
    Write-Output "=== workbuddy-privacy-guard | HARDEN$(if ($DryRun) { ' (DRY-RUN)' }) ==="
    foreach ($r in $fileResults) { Write-Output "  [FILE] $($r.Action) | $($r.Path)" }
    foreach ($r in $dirResults)  { Write-Output "  [DIR]  $($r.Action) | $($r.Path) ($($r.Detail))" }
    foreach ($r in $netResults)  { Write-Output "  [NET]  $($r.Action)" }
    Write-Output ''
    Write-Output 'Reminder: Restart WorkBuddy for running processes to pick up the ACL block.'
    Write-Output 'Reminder: If using Clash/Mihomo/Shadowrocket TUN/fake-ip, import rules/ as hosts is bypassed.'
    Write-Output 'Rollback: .\wb-guard.ps1 restore'
    Write-Output ''
}

function Invoke-RestoreCommand {
    if (-not $DryRun) {
        Assert-IsAdministrator -Operation 'restore'
    }

    $audit = Invoke-WorkBuddyAudit -Config $config -InstallPaths $InstallPaths -HostsPath $effectiveHostsPath -LogPath $LogPath
    $state = Read-GuardState -StateDir $effectiveStateDir

    $allFiles = [System.Collections.Generic.HashSet[string]]([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($b in $audit.Binaries) { $null = $allFiles.Add($b.Path) }
    foreach ($f in $state.ProtectedFiles) { $null = $allFiles.Add($f) }

    $fileResults = [System.Collections.Generic.List[psobject]]::new()
    foreach ($path in ($allFiles | Sort-Object)) {
        $fileResults.Add((Restore-TargetFile -Path $path -Config $config -DryRun:$DryRun))
    }

    $dirResults = [System.Collections.Generic.List[psobject]]::new()
    if (-not $AclOnly) {
        $allDirs = [System.Collections.Generic.HashSet[string]]([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($spec in $config.ArtifactDirs) {
            if (-not [string]::IsNullOrWhiteSpace($spec.Path)) { $null = $allDirs.Add($spec.Path) }
        }
        foreach ($d in $state.LockedDirs) { $null = $allDirs.Add($d) }
        foreach ($path in ($allDirs | Sort-Object)) {
            $dirResults.Add((Restore-ArtifactDir -Path $path -Config $config -DryRun:$DryRun))
        }
    }

    $netResults = [System.Collections.Generic.List[psobject]]::new()
    if (-not $AclOnly -and -not $SkipNetwork) {
        $netResults.Add((Clear-ManagedHostsBlock -HostsPath $effectiveHostsPath -Config $config -DryRun:$DryRun))
        if (-not $NoFirewall) {
            $netResults.Add((Remove-TelemetryFirewallRule -Config $config -DryRun:$DryRun))
        }
    }

    $taskResult = $null
    if (-not $AclOnly) {
        $taskResult = Unregister-AutoReapplyTask -Config $config -DryRun:$DryRun
    }

    if (-not $DryRun -and -not $AclOnly) {
        $null = Write-GuardState -StateDir $effectiveStateDir -ProtectedFiles @() -LockedDirs @()
    } elseif (-not $DryRun -and $AclOnly) {
        $null = Write-GuardState -StateDir $effectiveStateDir -ProtectedFiles @() -LockedDirs @($state.LockedDirs)
    }

    $summary = [PSCustomObject]@{
        Command     = 'restore'
        DryRun      = [bool]$DryRun
        FileResults = @($fileResults)
        DirResults  = @($dirResults)
        NetResults  = @($netResults)
        TaskResult  = $taskResult
    }

    if ($Json) {
        $summary | ConvertTo-Json -Depth 6
        return
    }

    Write-Output ''
    Write-Output "=== workbuddy-privacy-guard | RESTORE$(if ($DryRun) { ' (DRY-RUN)' }) ==="
    foreach ($r in $fileResults) { Write-Output "  [FILE] $($r.Action) | $($r.Path)" }
    foreach ($r in $dirResults)  { Write-Output "  [DIR]  $($r.Action) | $($r.Path)" }
    foreach ($r in $netResults)  { Write-Output "  [NET]  $($r.Action)" }
    if ($taskResult) { Write-Output "  [TASK] $($taskResult.Action)" }
    Write-Output ''
}

switch ($cmd) {
    'audit' {
        $audit = Invoke-WorkBuddyAudit -Config $config -InstallPaths $InstallPaths -HostsPath $effectiveHostsPath -LogPath $LogPath
        Write-AuditReport -Audit $audit -AsJson:$Json
    }
    'harden' {
        Invoke-HardenCommand
    }
    'restore' {
        Invoke-RestoreCommand
    }
    'export-rules' {
        $targetDir = if ([string]::IsNullOrWhiteSpace($OutputDir)) { Join-Path $scriptDir 'rules' } else { $OutputDir }
        $written = Export-ProxyRules -OutputDir $targetDir -Config $config
        if ($Json) {
            [PSCustomObject]@{ Command = 'export-rules'; OutputDir = $targetDir; Files = $written } | ConvertTo-Json -Depth 4
        } else {
            Write-Output "Exported proxy rule files to: $targetDir"
            foreach ($f in $written) { Write-Output "  - $f" }
        }
    }
    'guard-task' {
        if (-not $DryRun) { Assert-IsAdministrator -Operation 'guard-task' }
        $res = if ($RemoveTask) {
            Unregister-AutoReapplyTask -Config $config -DryRun:$DryRun
        } else {
            Register-AutoReapplyTask -ScriptPath $MyInvocation.MyCommand.Path -Config $config -DryRun:$DryRun
        }
        if ($Json) {
            $res | ConvertTo-Json -Depth 4
        } else {
            Write-Output "[TASK] $($res.Action): $($res.TaskName)"
        }
    }
}
