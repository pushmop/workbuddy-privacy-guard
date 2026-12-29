# Run-Tests.ps1 - Self-contained automated tests for workbuddy-privacy-guard (Windows PS 5.1+).

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent
. (Join-Path $repoRoot 'src\win\Contracts.ps1')
. (Join-Path $repoRoot 'src\win\AclGuard.ps1')
. (Join-Path $repoRoot 'src\win\NetworkGuard.ps1')
. (Join-Path $repoRoot 'src\win\Discovery.ps1')
. (Join-Path $repoRoot 'src\win\TaskGuard.ps1')
. (Join-Path $repoRoot 'src\win\Reporter.ps1')

$script:Passed = 0
$script:Failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        $script:Passed++
        Write-Output "  [PASS] $Message"
    } else {
        $script:Failed++
        Write-Output "  [FAIL] $Message"
    }
}

function Assert-Throws {
    param([scriptblock]$Action, [string]$Message)
    $threw = $false
    try {
        & $Action
    } catch {
        $threw = $true
    }
    Assert-True -Condition $threw -Message $Message
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("wb-guard-test-" + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tempRoot -Force

try {
    $config = Get-GuardConfig

    Write-Output '--- [1] Contracts / Fail-Closed Validation ---'
    Assert-True ($config.AllDomains.Count -eq 8) 'AllDomains contains 8 endpoints'
    Assert-True ($config.EveryoneSid -eq '*S-1-1-0') 'Uses locale-independent SID *S-1-1-0'
    Assert-Throws { Assert-ValidCommand -Command 'bogus' -ValidCommands $config.ValidCommands } 'Rejects unsupported command'
    Assert-Throws { Assert-NonEmptyPath -Path '   ' -Label 'TestPath' } 'Rejects whitespace path'

    Write-Output '--- [2] Discovery (Multi-version + Streaming Log) ---'
    $installNew = Join-Path $tempRoot 'WorkBuddyNew'
    $installOld = Join-Path $tempRoot 'WorkBuddyOld'
    $verDir = Join-Path $installNew 'versions\5.13.2'
    $turingDir = Join-Path $verDir 'resources\app.asar.unpacked\native\turing-sdk\build\Release'
    $qimeiDir = Join-Path $verDir 'resources\app.asar.unpacked\node_modules\@tencent\qimei-node\build\Release'
    $oldRes = Join-Path $installOld 'resources'
    $null = New-Item -ItemType Directory -Path $turingDir, $qimeiDir, $oldRes -Force

    $fTuringNode = Join-Path $turingDir 'turing_sdk.node'
    $fTuringDll  = Join-Path $turingDir 'TuringShieldSDK.dll'
    $fQimeiDll   = Join-Path $qimeiDir 'qimei.dll'
    $fQimeiNode  = Join-Path $qimeiDir 'qimei.node'
    $fOldQimei   = Join-Path $oldRes 'qimei.dll'
    foreach ($f in @($fTuringNode, $fTuringDll, $fQimeiDll, $fQimeiNode, $fOldQimei)) {
        [System.IO.File]::WriteAllText($f, "stub-$f", [System.Text.Encoding]::UTF8)
    }

    $mockLog = Join-Path $tempRoot 'main.log'
    $nowIso = [DateTime]::UtcNow.ToString('o')
    $oldIso = [DateTime]::UtcNow.AddDays(-5).ToString('o')
    $logLines = @(
        "{`"timestamp`":`"$oldIso`",`"scope`":`"turing-sdk`",`"message`":[`"[TuringSdk] background device token refresh ready`"]}",
        "{`"timestamp`":`"$nowIso`",`"scope`":`"turing-sdk`",`"message`":[`"[TuringSdk] background device token refresh ready`"]}",
        "{`"timestamp`":`"$nowIso`",`"scope`":`"qimei`",`"message`":[`"[QimeiDetector] getCached hit from file`"]}"
    )
    [System.IO.File]::WriteAllLines($mockLog, $logLines, [System.Text.Encoding]::UTF8)

    $audit = Invoke-WorkBuddyAudit -Config $config -InstallPaths @($installNew, $installOld) -HostsPath (Join-Path $tempRoot 'hosts') -LogPath $mockLog
    Assert-True ($audit.Summary.InstallCount -eq 2) 'Detects both installs'
    Assert-True ($audit.Summary.BinaryTotal -eq 5) 'Detects all 5 target binaries across versioned + legacy roots'
    Assert-True ($audit.Summary.ActiveCount -eq 5) 'All binaries start ACTIVE'
    Assert-True ($audit.LogStats.TuringRefreshTotal -eq 2) 'Counts 2 total Turing refreshes'
    Assert-True ($audit.LogStats.TuringRefreshLast24h -eq 1) 'Counts 1 Turing refresh in last 24h'
    Assert-True ($audit.LogStats.QimeiHitsTotal -eq 1) 'Counts 1 QIMEI hit'

    Write-Output '--- [3] AclGuard (Real NTFS Deny ACE + Restore) ---'
    $protRes = Protect-TargetFile -Path $fTuringDll -Config $config
    Assert-True ($protRes.Action -eq 'Protected') 'Protect-TargetFile applies Deny ACE'
    Assert-True (Test-EveryoneDenyAcl -Path $fTuringDll -SidRaw $config.EveryoneSidRaw -TargetType 'File') 'Test-EveryoneDenyAcl detects protected file'

    $readBlocked = $false
    try {
        $null = [System.IO.File]::ReadAllBytes($fTuringDll)
    } catch {
        $readBlocked = $true
    }
    Assert-True $readBlocked 'OS blocks ReadAllBytes on protected file'

    $auditProtected = Invoke-WorkBuddyAudit -Config $config -InstallPaths @($installNew) -HostsPath (Join-Path $tempRoot 'hosts') -LogPath $mockLog
    $protEntry = $auditProtected.Binaries | Where-Object { $_.Path -eq $fTuringDll } | Select-Object -First 1
    Assert-True ($protEntry.Status -eq 'PROTECTED' -and $protEntry.Sha256Short -eq '<protected>') 'Discovery handles denied file cleanly without crashing'

    $idempotent = Protect-TargetFile -Path $fTuringDll -Config $config
    Assert-True ($idempotent.Action -eq 'AlreadyProtected') 'Protect-TargetFile is idempotent'

    $restRes = Restore-TargetFile -Path $fTuringDll -Config $config
    Assert-True ($restRes.Action -eq 'Restored') 'Restore-TargetFile removes Deny ACE'
    Assert-True (-not (Test-EveryoneDenyAcl -Path $fTuringDll -SidRaw $config.EveryoneSidRaw -TargetType 'File')) 'Test-EveryoneDenyAcl returns false after restore'

    $bytesAfter = [System.IO.File]::ReadAllBytes($fTuringDll)
    Assert-True ($bytesAfter.Length -gt 0) 'File is readable again after restore with zero corruption'

    Write-Output '--- [4] Artifact Directory Clean & Write-Lock ---'
    $artDir = Join-Path $tempRoot 'TuringShieldMock'
    $null = New-Item -ItemType Directory -Path $artDir -Force
    [System.IO.File]::WriteAllText((Join-Path $artDir 'cache.bin'), 'stale', [System.Text.Encoding]::UTF8)

    $lockRes = Protect-ArtifactDir -Path $artDir -Config $config
    Assert-True ($lockRes.Action -eq 'CleanedAndLocked' -and $lockRes.Removed -eq 1) 'Cleans stale file and locks dir'
    Assert-True (Test-EveryoneDenyAcl -Path $artDir -SidRaw $config.EveryoneSidRaw -TargetType 'Directory') 'Directory Deny write ACE active'

    $writeBlocked = $false
    try {
        [System.IO.File]::WriteAllText((Join-Path $artDir 'new.bin'), 'x', [System.Text.Encoding]::UTF8)
    } catch {
        $writeBlocked = $true
    }
    Assert-True $writeBlocked 'OS blocks creating new file inside locked dir'

    $unlockRes = Restore-ArtifactDir -Path $artDir -Config $config
    Assert-True ($unlockRes.Action -eq 'Unlocked') 'Unlocks artifact directory cleanly'

    Write-Output '--- [5] NetworkGuard (Hosts Idempotency + Rule Export) ---'
    $mockHosts = Join-Path $tempRoot 'hosts'
    [System.IO.File]::WriteAllText($mockHosts, "127.0.0.1 localhost`r`n192.0.2.1 example.invalid`r`n", [System.Text.Encoding]::UTF8)

    $null = Set-ManagedHostsBlock -HostsPath $mockHosts -Config $config
    $null = Set-ManagedHostsBlock -HostsPath $mockHosts -Config $config
    $hostsContent = [System.IO.File]::ReadAllText($mockHosts, [System.Text.Encoding]::UTF8)
    $beginOccurrences = ([regex]::Matches($hostsContent, [regex]::Escape($config.HostsBeginMarker))).Count
    Assert-True ($beginOccurrences -eq 1) 'Double Set-ManagedHostsBlock does not duplicate block'
    Assert-True ((Test-HostsBlockActive -HostsPath $mockHosts -Config $config).Present) 'Test-HostsBlockActive reports all 8 domains present'
    Assert-True ($hostsContent -match '192\.0\.2\.1 example\.invalid') 'Preserves unrelated host entry'

    $null = Clear-ManagedHostsBlock -HostsPath $mockHosts -Config $config
    $hostsAfter = [System.IO.File]::ReadAllText($mockHosts, [System.Text.Encoding]::UTF8)
    Assert-True (-not $hostsAfter.Contains($config.HostsBeginMarker)) 'Clear removes managed block'
    Assert-True ($hostsAfter -match '192\.0\.2\.1 example\.invalid') 'Clear preserves unrelated host entry'

    $ruleOut = Join-Path $tempRoot 'rules-export'
    $exported = Export-ProxyRules -OutputDir $ruleOut -Config $config
    Assert-True ($exported.Count -eq 4) 'Exports 4 proxy rule files'
    foreach ($rf in $exported) {
        $rc = [System.IO.File]::ReadAllText($rf, [System.Text.Encoding]::UTF8)
        $allPresent = $true
        foreach ($d in $config.AllDomains) {
            if (-not $rc.Contains($d)) { $allPresent = $false }
        }
        Assert-True $allPresent "Exported rule file contains all 8 domains: $(Split-Path -Path $rf -Leaf)"
    }

    Write-Output '--- [6] State Roundtrip & Nonexistent Target Fail-Closed ---'
    $stateDir = Join-Path $tempRoot 'state'
    $null = Write-GuardState -StateDir $stateDir -ProtectedFiles @($fTuringDll, $fTuringDll) -LockedDirs @()
    $stateEmptyDirs = Read-GuardState -StateDir $stateDir
    Assert-True ($stateEmptyDirs.ProtectedFiles.Count -eq 1 -and $stateEmptyDirs.LockedDirs.Count -eq 0) 'Write-GuardState accepts empty LockedDirs array and deduplicates ProtectedFiles'
    $null = Write-GuardState -StateDir $stateDir -ProtectedFiles @() -LockedDirs @($artDir)
    $stateEmptyFiles = Read-GuardState -StateDir $stateDir
    Assert-True ($stateEmptyFiles.ProtectedFiles.Count -eq 0 -and $stateEmptyFiles.LockedDirs.Count -eq 1) 'Write-GuardState accepts empty ProtectedFiles array'
    Assert-Throws { Protect-TargetFile -Path (Join-Path $tempRoot 'missing.dll') -Config $config } 'Protect-TargetFile fails closed on missing file'
} finally {
    # Ensure any Deny ACLs left by a failed assertion are stripped before deleting temp dir.
    if (Test-Path -LiteralPath $tempRoot) {
        Get-ChildItem -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $null = Invoke-Icacls -Arguments @($_.FullName, '/remove:d', '*S-1-1-0')
        }
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Output ''
Write-Output "TEST SUMMARY: passed=$script:Passed failed=$script:Failed"
if ($script:Failed -gt 0) {
    exit 1
}
exit 0
