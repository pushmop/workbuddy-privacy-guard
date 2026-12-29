# AclGuard.ps1 - Zero-binary-modification NTFS ACL protection and restoration engine.

Set-StrictMode -Version Latest

function Invoke-Icacls {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    $icaclsPath = if ($env:SystemRoot) {
        Join-Path $env:SystemRoot 'System32\icacls.exe'
    } else {
        'icacls.exe'
    }

    $output = & $icaclsPath @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    return [PSCustomObject]@{
        ExitCode = $exitCode
        Output   = (@($output) -join "`n").Trim()
    }
}

function Test-EveryoneDenyAcl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$SidRaw,
        [Parameter(Mandatory = $true)]
        [ValidateSet('File', 'Directory')]
        [string]$TargetType
    )

    $validPath = Assert-NonEmptyPath -Path $Path -Label 'ACL target path'
    if (-not (Test-Path -LiteralPath $validPath)) {
        throw "ACL target does not exist: $validPath"
    }

    $everyoneSid = New-Object System.Security.Principal.SecurityIdentifier($SidRaw)
    $acl = Get-Acl -LiteralPath $validPath
    foreach ($rule in $acl.Access) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Deny) {
            continue
        }
        try {
            $ruleSid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
        } catch {
            continue
        }
        if ($ruleSid.Value -ne $everyoneSid.Value) {
            continue
        }
        $rights = [int]$rule.FileSystemRights
        if ($TargetType -eq 'File') {
            $readBit = [int][System.Security.AccessControl.FileSystemRights]::ReadData
            $execBit = [int][System.Security.AccessControl.FileSystemRights]::ExecuteFile
            if (($rights -band $readBit) -ne 0 -or ($rights -band $execBit) -ne 0) {
                return $true
            }
        } else {
            $writeBit = [int][System.Security.AccessControl.FileSystemRights]::WriteData
            $createBit = [int][System.Security.AccessControl.FileSystemRights]::CreateFiles
            $appendBit = [int][System.Security.AccessControl.FileSystemRights]::AppendData
            if (($rights -band $writeBit) -ne 0 -or ($rights -band $createBit) -ne 0 -or ($rights -band $appendBit) -ne 0) {
                return $true
            }
        }
    }
    return $false
}

function Protect-TargetFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [psobject]$Config,
        [switch]$DryRun
    )

    $validPath = Assert-NonEmptyPath -Path $Path -Label 'Target file'
    if (-not (Test-Path -LiteralPath $validPath -PathType Leaf)) {
        throw "Target file not found: $validPath"
    }

    $alreadyProtected = Test-EveryoneDenyAcl -Path $validPath -SidRaw $Config.EveryoneSidRaw -TargetType 'File'
    if ($alreadyProtected) {
        return [PSCustomObject]@{ Path = $validPath; Action = 'AlreadyProtected'; Ok = $true; Detail = 'Deny ACE already present' }
    }

    if ($DryRun) {
        return [PSCustomObject]@{ Path = $validPath; Action = 'WouldProtect'; Ok = $true; Detail = "icacls /deny $($Config.EveryoneSid):$($Config.FileDenyRights)" }
    }

    $res = Invoke-Icacls -Arguments @($validPath, '/deny', "$($Config.EveryoneSid):$($Config.FileDenyRights)")
    if ($res.ExitCode -ne 0) {
        throw "icacls failed (exit $($res.ExitCode)) protecting '$validPath': $($res.Output)"
    }

    if (-not (Test-EveryoneDenyAcl -Path $validPath -SidRaw $Config.EveryoneSidRaw -TargetType 'File')) {
        throw "Post-condition failed: Deny ACE not detected after icacls on '$validPath'."
    }

    return [PSCustomObject]@{ Path = $validPath; Action = 'Protected'; Ok = $true; Detail = 'Applied Everyone:(RX) Deny ACE' }
}

function Restore-TargetFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [psobject]$Config,
        [switch]$DryRun
    )

    $validPath = Assert-NonEmptyPath -Path $Path -Label 'Target file'
    if (-not (Test-Path -LiteralPath $validPath -PathType Leaf)) {
        return [PSCustomObject]@{ Path = $validPath; Action = 'Missing'; Ok = $true; Detail = 'File no longer exists' }
    }

    $isProtected = Test-EveryoneDenyAcl -Path $validPath -SidRaw $Config.EveryoneSidRaw -TargetType 'File'
    if (-not $isProtected) {
        return [PSCustomObject]@{ Path = $validPath; Action = 'AlreadyActive'; Ok = $true; Detail = 'No Everyone Deny ACE present' }
    }

    if ($DryRun) {
        return [PSCustomObject]@{ Path = $validPath; Action = 'WouldRestore'; Ok = $true; Detail = "icacls /remove:d $($Config.EveryoneSid)" }
    }

    $res = Invoke-Icacls -Arguments @($validPath, '/remove:d', $Config.EveryoneSid)
    if ($res.ExitCode -ne 0) {
        throw "icacls failed (exit $($res.ExitCode)) restoring '$validPath': $($res.Output)"
    }

    if (Test-EveryoneDenyAcl -Path $validPath -SidRaw $Config.EveryoneSidRaw -TargetType 'File') {
        throw "Post-condition failed: Deny ACE still present after restore on '$validPath'."
    }

    return [PSCustomObject]@{ Path = $validPath; Action = 'Restored'; Ok = $true; Detail = 'Removed Everyone Deny ACE' }
}

function Clear-DirectoryContents {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $items = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)
    $removed = 0
    foreach ($item in $items) {
        Remove-Item -LiteralPath $item.FullName -Recurse -Force -ErrorAction Stop
        $removed++
    }
    return $removed
}

function Protect-ArtifactDir {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [psobject]$Config,
        [switch]$SkipClean,
        [switch]$DryRun
    )

    $validPath = Assert-NonEmptyPath -Path $Path -Label 'Artifact directory'
    if (-not (Test-Path -LiteralPath $validPath -PathType Container)) {
        return [PSCustomObject]@{ Path = $validPath; Action = 'NotPresent'; Removed = 0; Ok = $true; Detail = 'Directory does not exist' }
    }

    $alreadyLocked = Test-EveryoneDenyAcl -Path $validPath -SidRaw $Config.EveryoneSidRaw -TargetType 'Directory'
    if ($DryRun) {
        $count = if ($SkipClean) { 0 } else { @(Get-ChildItem -LiteralPath $validPath -Force -ErrorAction SilentlyContinue).Count }
        return [PSCustomObject]@{
            Path    = $validPath
            Action  = 'WouldLock'
            Removed = $count
            Ok      = $true
            Detail  = if ($SkipClean) { "Lock only ($($Config.DirDenyRights))" } else { "Clear $count top-level item(s) and lock ($($Config.DirDenyRights))" }
        }
    }

    $removedCount = 0
    if ($alreadyLocked) {
        # Temporarily unlock to allow cleaning stale files if requested.
        if (-not $SkipClean) {
            $unlockRes = Invoke-Icacls -Arguments @($validPath, '/remove:d', $Config.EveryoneSid)
            if ($unlockRes.ExitCode -ne 0) {
                throw "Failed unlocking '$validPath' before clean: $($unlockRes.Output)"
            }
            $removedCount = Clear-DirectoryContents -Path $validPath
            $relockRes = Invoke-Icacls -Arguments @($validPath, '/deny', "$($Config.EveryoneSid):$($Config.DirDenyRights)")
            if ($relockRes.ExitCode -ne 0) {
                throw "Failed re-locking '$validPath': $($relockRes.Output)"
            }
            return [PSCustomObject]@{ Path = $validPath; Action = 'CleanedAndLocked'; Removed = $removedCount; Ok = $true; Detail = "Cleared $removedCount item(s) and kept Deny write lock" }
        }
        return [PSCustomObject]@{ Path = $validPath; Action = 'AlreadyLocked'; Removed = 0; Ok = $true; Detail = 'Deny write ACE already present' }
    }

    if (-not $SkipClean) {
        $removedCount = Clear-DirectoryContents -Path $validPath
    }

    $lockRes = Invoke-Icacls -Arguments @($validPath, '/deny', "$($Config.EveryoneSid):$($Config.DirDenyRights)")
    if ($lockRes.ExitCode -ne 0) {
        throw "icacls failed (exit $($lockRes.ExitCode)) locking '$validPath': $($lockRes.Output)"
    }

    if (-not (Test-EveryoneDenyAcl -Path $validPath -SidRaw $Config.EveryoneSidRaw -TargetType 'Directory')) {
        throw "Post-condition failed: Deny write ACE not detected on '$validPath'."
    }

    return [PSCustomObject]@{
        Path    = $validPath
        Action  = if ($SkipClean) { 'Locked' } else { 'CleanedAndLocked' }
        Removed = $removedCount
        Ok      = $true
        Detail  = if ($SkipClean) { 'Applied Everyone:(W,DC) Deny ACE' } else { "Cleared $removedCount item(s) and applied Everyone:(W,DC) Deny ACE" }
    }
}

function Restore-ArtifactDir {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [psobject]$Config,
        [switch]$DryRun
    )

    $validPath = Assert-NonEmptyPath -Path $Path -Label 'Artifact directory'
    if (-not (Test-Path -LiteralPath $validPath -PathType Container)) {
        return [PSCustomObject]@{ Path = $validPath; Action = 'NotPresent'; Ok = $true; Detail = 'Directory does not exist' }
    }

    $isLocked = Test-EveryoneDenyAcl -Path $validPath -SidRaw $Config.EveryoneSidRaw -TargetType 'Directory'
    if (-not $isLocked) {
        return [PSCustomObject]@{ Path = $validPath; Action = 'AlreadyUnlocked'; Ok = $true; Detail = 'No Everyone Deny ACE present' }
    }

    if ($DryRun) {
        return [PSCustomObject]@{ Path = $validPath; Action = 'WouldUnlock'; Ok = $true; Detail = "icacls /remove:d $($Config.EveryoneSid)" }
    }

    $res = Invoke-Icacls -Arguments @($validPath, '/remove:d', $Config.EveryoneSid)
    if ($res.ExitCode -ne 0) {
        throw "icacls failed (exit $($res.ExitCode)) unlocking '$validPath': $($res.Output)"
    }

    if (Test-EveryoneDenyAcl -Path $validPath -SidRaw $Config.EveryoneSidRaw -TargetType 'Directory') {
        throw "Post-condition failed: Deny ACE still present after unlocking '$validPath'."
    }

    return [PSCustomObject]@{ Path = $validPath; Action = 'Unlocked'; Ok = $true; Detail = 'Removed Everyone Deny ACE' }
}
