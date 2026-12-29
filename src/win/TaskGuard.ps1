# TaskGuard.ps1 - Optional scheduled task to re-apply ACLs after client auto-updates.

Set-StrictMode -Version Latest

function Register-AutoReapplyTask {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ScriptPath,
        [Parameter(Mandatory = $true)]
        [psobject]$Config,
        [switch]$DryRun
    )

    $validScript = Assert-NonEmptyPath -Path $ScriptPath -Label 'ScriptPath'
    if (-not (Test-Path -LiteralPath $validScript -PathType Leaf)) {
        throw "Guard script not found: $validScript"
    }
    if (-not (Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue)) {
        throw 'ScheduledTasks PowerShell module is unavailable on this host.'
    }

    $argString = "-NoProfile -ExecutionPolicy Bypass -File `"$validScript`" harden -AclOnly -SkipClean"
    if ($DryRun) {
        return [PSCustomObject]@{ TaskName = $Config.TaskName; Action = 'WouldRegisterTask'; Detail = $argString; Ok = $true }
    }

    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argString
    $triggerLogon = New-ScheduledTaskTrigger -AtLogOn
    $triggerDaily = New-ScheduledTaskTrigger -Daily -At '09:00AM'
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Highest

    $null = Register-ScheduledTask -TaskName $Config.TaskName -Action $action -Trigger @($triggerLogon, $triggerDaily) -Settings $settings -Principal $principal -Description 'Re-applies workbuddy-privacy-guard NTFS Deny ACLs after WorkBuddy auto-updates.' -Force
    return [PSCustomObject]@{ TaskName = $Config.TaskName; Action = 'RegisteredTask'; Detail = 'Runs at logon and daily at 09:00'; Ok = $true }
}

function Unregister-AutoReapplyTask {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Config,
        [switch]$DryRun
    )

    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        return [PSCustomObject]@{ TaskName = $Config.TaskName; Action = 'SkippedNoCmdlet'; Ok = $true }
    }

    $existing = Get-ScheduledTask -TaskName $Config.TaskName -ErrorAction SilentlyContinue
    if (-not $existing) {
        return [PSCustomObject]@{ TaskName = $Config.TaskName; Action = 'NoTask'; Ok = $true }
    }

    if ($DryRun) {
        return [PSCustomObject]@{ TaskName = $Config.TaskName; Action = 'WouldRemoveTask'; Ok = $true }
    }

    Unregister-ScheduledTask -TaskName $Config.TaskName -Confirm:$false -ErrorAction Stop
    return [PSCustomObject]@{ TaskName = $Config.TaskName; Action = 'RemovedTask'; Ok = $true }
}
