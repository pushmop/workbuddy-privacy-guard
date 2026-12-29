# Reporter.ps1 - High-signal ASCII terminal reporter for audit and action results.

Set-StrictMode -Version Latest

function Write-AuditReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Audit,
        [switch]$AsJson
    )

    if ($AsJson) {
        $Audit | ConvertTo-Json -Depth 6
        return
    }

    Write-Output ''
    Write-Output "=== workbuddy-privacy-guard v$($Audit.Version) | AUDIT REPORT ==="
    Write-Output "Host: $($Audit.HostName) | Admin: $($Audit.IsAdmin) | LastLaunchVersion: $(if ($Audit.LastLaunchVersion) { $Audit.LastLaunchVersion } else { 'unknown' })"
    Write-Output "Installs: $($Audit.Summary.InstallCount) | Target Binaries: $($Audit.Summary.BinaryTotal) (ACTIVE: $($Audit.Summary.ActiveCount), PROTECTED: $($Audit.Summary.ProtectedCount))"
    Write-Output ''

    Write-Output '[1] Installations'
    if ($Audit.InstallRoots.Count -eq 0) {
        Write-Output '  (none detected)'
    } else {
        foreach ($r in $Audit.InstallRoots) {
            Write-Output "  - $r"
        }
    }
    Write-Output ''

    Write-Output '[2] Embedded Fingerprint Binaries'
    if ($Audit.Binaries.Count -eq 0) {
        Write-Output '  (none detected)'
    } else {
        foreach ($b in $Audit.Binaries) {
            $tag = if ($b.Status -eq 'PROTECTED') { '[PROTECTED]' } else { '[ACTIVE]   ' }
            Write-Output "  $tag $($b.Name) | ver=$($b.Version) | sha256=$($b.Sha256Short) | $($b.Path)"
        }
    }
    Write-Output ''

    Write-Output '[3] Persistent Cache Directories'
    foreach ($d in $Audit.ArtifactDirs) {
        $state = if (-not $d.Exists) {
            'ABSENT'
        } elseif ($d.Locked) {
            "LOCKED (files=$($d.FileCount))"
        } else {
            "OPEN   (files=$($d.FileCount))"
        }
        $note = if ($d.SharedRisk) { ' [SHARED - opt-in only]' } else { '' }
        Write-Output "  - $($d.Name): $state$note | $($d.Path)"
        if ($d.Exists -and $d.LatestUtc) {
            Write-Output "      latest write (UTC): $($d.LatestUtc)"
        }
    }
    Write-Output ''

    if ($Audit.CoexistingTencent.Count -gt 0) {
        Write-Output '[!] Co-existing Tencent Apps Detected'
        foreach ($app in $Audit.CoexistingTencent) {
            Write-Output "  - $app"
        }
        Write-Output '  Note: ProgramData\Tencent\qimei is NOT cleaned/locked unless -IncludeQimeiCache is passed.'
        Write-Output ''
    }

    Write-Output '[4] Telemetry Activity (main.log)'
    if (-not $Audit.LogStats.Exists) {
        Write-Output "  Log not found: $($Audit.LogStats.LogPath)"
    } else {
        Write-Output "  TuringSdk token refreshes : total=$($Audit.LogStats.TuringRefreshTotal) | last24h=$($Audit.LogStats.TuringRefreshLast24h) | last=$($Audit.LogStats.LastTuringEventUtc)"
        Write-Output "  QIMEI detector/env hits   : total=$($Audit.LogStats.QimeiHitsTotal) | last24h=$($Audit.LogStats.QimeiLast24h) | last=$($Audit.LogStats.LastQimeiEventUtc)"
    }
    Write-Output ''

    Write-Output '[5] Network Controls'
    $hostsLabel = if ($Audit.HostsStatus.Present) { 'ACTIVE' } else { 'NOT SET' }
    $fwLabel = if ($Audit.FirewallRule) { 'ACTIVE' } else { 'NOT SET' }
    Write-Output "  Hosts block     : $hostsLabel ($($Audit.HostsStatus.MatchedCount)/$($Audit.HostsStatus.TotalDomains) domains)"
    Write-Output "  Firewall rule   : $fwLabel (snapshot IP block)"
    Write-Output '  Proxy reminder  : If you use Clash/Mihomo/Shadowrocket TUN/fake-ip, hosts is bypassed!'
    Write-Output '                    Run: .\wb-guard.ps1 export-rules -OutputDir .\out\rules'
    Write-Output ''

    if ($Audit.Summary.ActiveCount -gt 0) {
        Write-Output 'Next step (zero binary modification, reversible):'
        Write-Output '  .\wb-guard.ps1 harden'
    } else {
        Write-Output 'Status: All detected fingerprint binaries are protected.'
    }
    Write-Output ''
}
