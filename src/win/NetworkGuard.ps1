# NetworkGuard.ps1 - Hosts block manager, optional firewall rules, and proxy rule exporter.

Set-StrictMode -Version Latest

function Remove-ManagedBlockFromText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Content,
        [Parameter(Mandatory = $true)]
        [string]$BeginMarker,
        [Parameter(Mandatory = $true)]
        [string]$EndMarker
    )

    $lines = [System.Collections.Generic.List[string]]::new()
    $inBlock = $false
    foreach ($line in ($Content -split "`r?`n")) {
        $trimmed = $line.Trim()
        if ($trimmed -eq $BeginMarker) {
            $inBlock = $true
            continue
        }
        if ($inBlock -and $trimmed -eq $EndMarker) {
            $inBlock = $false
            continue
        }
        if (-not $inBlock) {
            $lines.Add($line)
        }
    }

    while ($lines.Count -gt 0 -and [string]::IsNullOrWhiteSpace($lines[$lines.Count - 1])) {
        $lines.RemoveAt($lines.Count - 1)
    }

    if ($lines.Count -eq 0) {
        return ''
    }
    return (($lines -join "`r`n") + "`r`n")
}

function Build-ManagedHostsBlock {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Config
    )

    $block = [System.Collections.Generic.List[string]]::new()
    $block.Add($Config.HostsBeginMarker)
    foreach ($domain in $Config.AllDomains) {
        $block.Add("0.0.0.0 $domain")
    }
    $block.Add($Config.HostsEndMarker)
    return ($block -join "`r`n")
}

function Test-HostsBlockActive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$HostsPath,
        [Parameter(Mandatory = $true)]
        [psobject]$Config
    )

    if (-not (Test-Path -LiteralPath $HostsPath -PathType Leaf)) {
        return [PSCustomObject]@{ Present = $false; MatchedCount = 0; TotalDomains = $Config.AllDomains.Count }
    }

    $content = [System.IO.File]::ReadAllText($HostsPath, [System.Text.Encoding]::UTF8)
    $hasBegin = $content.Contains($Config.HostsBeginMarker)
    $hasEnd = $content.Contains($Config.HostsEndMarker)
    $matched = 0
    foreach ($domain in $Config.AllDomains) {
        if ($content -match "(?m)^\s*0\.0\.0\.0\s+$([regex]::Escape($domain))\s*$") {
            $matched++
        }
    }
    return [PSCustomObject]@{
        Present      = ($hasBegin -and $hasEnd -and $matched -eq $Config.AllDomains.Count)
        MatchedCount = $matched
        TotalDomains = $Config.AllDomains.Count
    }
}

function Set-ManagedHostsBlock {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$HostsPath,
        [Parameter(Mandatory = $true)]
        [psobject]$Config,
        [switch]$DryRun
    )

    $validHosts = Assert-NonEmptyPath -Path $HostsPath -Label 'HostsPath'
    $existing = if (Test-Path -LiteralPath $validHosts -PathType Leaf) {
        [System.IO.File]::ReadAllText($validHosts, [System.Text.Encoding]::UTF8)
    } else {
        ''
    }

    $cleaned = Remove-ManagedBlockFromText -Content $existing -BeginMarker $Config.HostsBeginMarker -EndMarker $Config.HostsEndMarker
    $block = Build-ManagedHostsBlock -Config $Config
    $updated = if ([string]::IsNullOrEmpty($cleaned)) {
        $block + "`r`n"
    } else {
        $cleaned + "`r`n" + $block + "`r`n"
    }

    if ($DryRun) {
        return [PSCustomObject]@{ Path = $validHosts; Action = 'WouldUpdateHosts'; Domains = $Config.AllDomains.Count; Ok = $true }
    }

    $parent = Split-Path -Path $validHosts -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $parent -Force
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($validHosts, $updated, $utf8NoBom)
    return [PSCustomObject]@{ Path = $validHosts; Action = 'UpdatedHosts'; Domains = $Config.AllDomains.Count; Ok = $true }
}

function Clear-ManagedHostsBlock {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$HostsPath,
        [Parameter(Mandatory = $true)]
        [psobject]$Config,
        [switch]$DryRun
    )

    $validHosts = Assert-NonEmptyPath -Path $HostsPath -Label 'HostsPath'
    if (-not (Test-Path -LiteralPath $validHosts -PathType Leaf)) {
        return [PSCustomObject]@{ Path = $validHosts; Action = 'HostsMissing'; Ok = $true }
    }

    $existing = [System.IO.File]::ReadAllText($validHosts, [System.Text.Encoding]::UTF8)
    $cleaned = Remove-ManagedBlockFromText -Content $existing -BeginMarker $Config.HostsBeginMarker -EndMarker $Config.HostsEndMarker
    if ($cleaned -eq $existing) {
        return [PSCustomObject]@{ Path = $validHosts; Action = 'NoManagedBlock'; Ok = $true }
    }

    if ($DryRun) {
        return [PSCustomObject]@{ Path = $validHosts; Action = 'WouldRemoveHostsBlock'; Ok = $true }
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($validHosts, $cleaned, $utf8NoBom)
    return [PSCustomObject]@{ Path = $validHosts; Action = 'RemovedHostsBlock'; Ok = $true }
}

function Resolve-DomainIps {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Domains
    )

    $ips = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($domain in $Domains) {
        try {
            $records = [System.Net.Dns]::GetHostAddresses($domain)
            foreach ($rec in $records) {
                $ip = $rec.IPAddressToString
                if ($ip -and $ip -ne '0.0.0.0' -and $ip -ne '127.0.0.1' -and $ip -ne '::1') {
                    $null = $ips.Add($ip)
                }
            }
        } catch {
            # Ignore offline/sinkholed domains during IP snapshot resolution.
        }
    }
    return @($ips | Sort-Object)
}

function Test-FirewallRulePresent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Config
    )

    if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
        return $false
    }
    $ruleName = "$($Config.FirewallRulePrefix)-BlockTelemetry"
    $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    return ($null -ne $existing)
}

function Set-TelemetryFirewallRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Config,
        [switch]$DryRun
    )

    if (-not (Get-Command New-NetFirewallRule -ErrorAction SilentlyContinue)) {
        return [PSCustomObject]@{ Action = 'SkippedNoCmdlet'; RemoteIps = 0; Ok = $true; Detail = 'NetSecurity module unavailable' }
    }

    $ips = @(Resolve-DomainIps -Domains $Config.AllDomains)
    $ruleName = "$($Config.FirewallRulePrefix)-BlockTelemetry"
    if ($ips.Count -eq 0) {
        return [PSCustomObject]@{ Action = 'SkippedNoResolvedIps'; RemoteIps = 0; Ok = $true; Detail = 'Domains already sinkholed or offline; use proxy rules for TUN/fake-ip' }
    }

    if ($DryRun) {
        return [PSCustomObject]@{ Action = 'WouldCreateFirewallRule'; RemoteIps = $ips.Count; Ok = $true; Detail = "Would block $($ips.Count) resolved IP(s)" }
    }

    $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    if ($existing) {
        Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop | Out-Null
    }
    $null = New-NetFirewallRule -DisplayName $ruleName -Direction Outbound -Action Block -RemoteAddress $ips -Profile Any -Description 'workbuddy-privacy-guard snapshot block for Tencent fingerprint/telemetry endpoints' -ErrorAction Stop
    return [PSCustomObject]@{ Action = 'CreatedFirewallRule'; RemoteIps = $ips.Count; Ok = $true; Detail = "Blocked $($ips.Count) resolved IP(s); note IP blocks are snapshot-only" }
}

function Remove-TelemetryFirewallRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Config,
        [switch]$DryRun
    )

    if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
        return [PSCustomObject]@{ Action = 'SkippedNoCmdlet'; Ok = $true }
    }

    $ruleName = "$($Config.FirewallRulePrefix)-BlockTelemetry"
    $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    if (-not $existing) {
        return [PSCustomObject]@{ Action = 'NoFirewallRule'; Ok = $true }
    }

    if ($DryRun) {
        return [PSCustomObject]@{ Action = 'WouldRemoveFirewallRule'; Ok = $true }
    }

    Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop | Out-Null
    return [PSCustomObject]@{ Action = 'RemovedFirewallRule'; Ok = $true }
}

function Export-ProxyRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OutputDir,
        [Parameter(Mandatory = $true)]
        [psobject]$Config
    )

    $validDir = Assert-NonEmptyPath -Path $OutputDir -Label 'OutputDir'
    if (-not (Test-Path -LiteralPath $validDir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $validDir -Force
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    $sgLines = [System.Collections.Generic.List[string]]::new()
    $sgLines.Add('#!name=WorkBuddy-Privacy-Guard')
    $sgLines.Add('#!desc=Block WorkBuddy embedded TuringShield/QIMEI fingerprint and Tencent telemetry endpoints')
    $sgLines.Add('')
    $sgLines.Add('[Rule]')
    foreach ($d in $Config.AllDomains) {
        $sgLines.Add("DOMAIN,$d,REJECT")
    }
    $sgPath = Join-Path $validDir 'shadowrocket.sgmodule'
    [System.IO.File]::WriteAllText($sgPath, (($sgLines -join "`n") + "`n"), $utf8NoBom)

    $clashLines = [System.Collections.Generic.List[string]]::new()
    $clashLines.Add('# WorkBuddy Privacy Guard - Clash / Mihomo rule-provider (behavior: classical)')
    $clashLines.Add('payload:')
    foreach ($d in $Config.AllDomains) {
        $clashLines.Add("  - DOMAIN,$d")
    }
    $clashPath = Join-Path $validDir 'clash-mihomo.yaml'
    [System.IO.File]::WriteAllText($clashPath, (($clashLines -join "`n") + "`n"), $utf8NoBom)

    $adhLines = [System.Collections.Generic.List[string]]::new()
    $adhLines.Add('! WorkBuddy Privacy Guard - AdGuard Home custom filtering rules')
    foreach ($d in $Config.AllDomains) {
        $adhLines.Add("||$d^")
    }
    $adhPath = Join-Path $validDir 'adguard-home.txt'
    [System.IO.File]::WriteAllText($adhPath, (($adhLines -join "`n") + "`n"), $utf8NoBom)

    $hostsLines = [System.Collections.Generic.List[string]]::new()
    $hostsLines.Add($Config.HostsBeginMarker)
    foreach ($d in $Config.AllDomains) {
        $hostsLines.Add("0.0.0.0 $d")
    }
    $hostsLines.Add($Config.HostsEndMarker)
    $hostsPath = Join-Path $validDir 'hosts.txt'
    [System.IO.File]::WriteAllText($hostsPath, (($hostsLines -join "`n") + "`n"), $utf8NoBom)

    return @($sgPath, $clashPath, $adhPath, $hostsPath)
}
