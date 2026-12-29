# Contracts.ps1 - Immutable-style configuration contracts and fail-closed validators.

Set-StrictMode -Version Latest

function Get-GuardConfig {
    [CmdletBinding()]
    param()

    $fingerprintDomains = @(
        'tdid.m.qq.com',
        'snowflake.qq.com',
        'turingminipro.sparta.html5.qq.com',
        'secureserver213.sparta.html5.qq.com'
    )

    $telemetryDomains = @(
        'galileotelemetry.tencent.com',
        'trace.inlong.qq.com',
        'oth.eve.mdt.qq.com',
        'beacon.qq.com'
    )

    $allDomains = @($fingerprintDomains + $telemetryDomains)

    $targetBinaries = @(
        'turing_sdk.node',
        'TuringShieldSDK.dll',
        'qimei.dll',
        'qimei.node'
    )

    $artifactDirs = @(
        [PSCustomObject]@{
            Name           = 'TuringShield'
            Path           = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'TuringShield' } else { '' }
            SharedRisk     = $false
            OptInOnly      = $false
            Description    = 'TuringShield local device token and risk cache'
        },
        [PSCustomObject]@{
            Name           = 'TDSData'
            Path           = if ($env:ProgramData) { Join-Path $env:ProgramData 'Tencent\TDSData' } else { 'C:\ProgramData\Tencent\TDSData' }
            SharedRisk     = $false
            OptInOnly      = $false
            Description    = 'Tencent TDSData fingerprint cache'
        },
        [PSCustomObject]@{
            Name           = 'qimei'
            Path           = if ($env:ProgramData) { Join-Path $env:ProgramData 'Tencent\qimei' } else { 'C:\ProgramData\Tencent\qimei' }
            SharedRisk     = $true
            OptInOnly      = $true
            Description    = 'Shared Tencent QIMEI cache (may be used by QQLive/QQ/WeChat)'
        }
    )

    return [PSCustomObject]@{
        ToolName            = 'workbuddy-privacy-guard'
        Version             = '0.1.0'
        EveryoneSid         = '*S-1-1-0'
        EveryoneSidRaw      = 'S-1-1-0'
        FileDenyRights      = '(RX)'
        DirDenyRights       = '(W,DC)'
        HostsBeginMarker    = '# BEGIN workbuddy-privacy-guard'
        HostsEndMarker      = '# END workbuddy-privacy-guard'
        FirewallRulePrefix  = 'WorkBuddyPrivacyGuard'
        TaskName            = 'WorkBuddyPrivacyGuard-AutoReapply'
        ValidCommands       = @('audit', 'harden', 'restore', 'export-rules', 'guard-task')
        TargetBinaries      = $targetBinaries
        FingerprintDomains  = $fingerprintDomains
        TelemetryDomains    = $telemetryDomains
        AllDomains          = $allDomains
        ArtifactDirs        = $artifactDirs
    }
}

function Assert-ValidCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Command,
        [Parameter(Mandatory = $true)]
        [string[]]$ValidCommands
    )

    if ([string]::IsNullOrWhiteSpace($Command)) {
        throw 'Command must not be empty.'
    }
    $normalized = $Command.Trim().ToLowerInvariant()
    if ($ValidCommands -notcontains $normalized) {
        throw "Unsupported command '$Command'. Allowed: $($ValidCommands -join ', ')."
    }
    return $normalized
}

function Assert-NonEmptyPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$Label
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "$Label must not be empty or whitespace."
    }
    return $Path.Trim()
}

function Test-IsAdministrator {
    [CmdletBinding()]
    param()

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-IsAdministrator {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Operation
    )

    if (-not (Test-IsAdministrator)) {
        throw "Operation '$Operation' requires an elevated (Administrator) PowerShell session."
    }
}

function Get-DefaultStateDir {
    [CmdletBinding()]
    param()

    if ($env:LOCALAPPDATA) {
        return (Join-Path $env:LOCALAPPDATA 'workbuddy-privacy-guard')
    }
    if ($env:USERPROFILE) {
        return (Join-Path $env:USERPROFILE '.workbuddy-privacy-guard')
    }
    throw 'Cannot determine default state directory because LOCALAPPDATA and USERPROFILE are unset.'
}

function Get-DefaultHostsPath {
    [CmdletBinding()]
    param()

    $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    return (Join-Path $sysRoot 'System32\drivers\etc\hosts')
}

function Read-GuardState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$StateDir
    )

    $stateFile = Join-Path $StateDir 'state.json'
    if (-not (Test-Path -LiteralPath $stateFile -PathType Leaf)) {
        return [PSCustomObject]@{
            Version        = '0.1.0'
            UpdatedAtUtc   = $null
            ProtectedFiles = @()
            LockedDirs     = @()
        }
    }

    $raw = Get-Content -LiteralPath $stateFile -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw "State file is empty or corrupt: $stateFile"
    }
    $parsed = $raw | ConvertFrom-Json
    return [PSCustomObject]@{
        Version        = if ($parsed.Version) { [string]$parsed.Version } else { '0.1.0' }
        UpdatedAtUtc   = $parsed.UpdatedAtUtc
        ProtectedFiles = @($parsed.ProtectedFiles | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        LockedDirs     = @($parsed.LockedDirs | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
}

function Write-GuardState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$StateDir,
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$ProtectedFiles,
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$LockedDirs
    )

    if (-not (Test-Path -LiteralPath $StateDir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $StateDir -Force
    }
    $stateFile = Join-Path $StateDir 'state.json'
    $payload = [PSCustomObject]@{
        Version        = '0.1.0'
        UpdatedAtUtc   = [DateTime]::UtcNow.ToString('o')
        ProtectedFiles = @($ProtectedFiles | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
        LockedDirs     = @($LockedDirs | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
    }
    $json = $payload | ConvertTo-Json -Depth 4
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($stateFile, $json, $utf8NoBom)
    return $stateFile
}
