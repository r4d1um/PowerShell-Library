# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
@{
    RootModule           = 'PCWatch.Core.psm1'
    ModuleVersion        = '2.3.0'
    GUID                 = '0f7e9485-8a9f-4abd-adca-3f26a8db254b'
    Author               = 'r4d1um'
    Copyright            = '(c) 2026 r4d1um. MIT License.'
    Description          = 'Shared engine for the PCWatch scripts: state bitmask, Preflight/Prepare/Execute/Post with rollback, reports, status files, event log, notifications, housekeeping, a scheduled-task installer, a common finding shape, a collector registry and text anonymising.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @(
        'New-PCWatchContext', 'Invoke-PCWatchPreflight', 'Invoke-PCWatchPrepare', 'Invoke-PCWatchExecute',
        'Invoke-PCWatchRun', 'Invoke-PCWatchScript', 'Assert-PCWatchStateType', 'Get-PCWatchBaseChecks',
        'New-PCWatchRunRecord', 'Test-PCWatchShouldNotify', 'Format-PCWatchMessage', 'Complete-PCWatchRun',
        'Invoke-PCWatchHousekeeping', 'Get-PCWatchRollbackStatus',
        'Test-PCWatchWindows', 'Test-PCWatchAdmin', 'Write-PCWatchEvent', 'Send-PCWatchNotification',
        'New-PCWatchInstallContext', 'New-PCWatchUninstallContext', 'ConvertTo-PCWatchArgumentString',
        'New-PCWatchFinding', 'Get-PCWatchFindingId', 'New-PCWatchCollectorRegistry', 'Register-PCWatchCollector',
        'Import-PCWatchCollectorFile', 'Import-PCWatchCollectors', 'Invoke-PCWatchCollectors',
        'New-PCWatchAnonymizer', 'ConvertTo-PCWatchAnonymousText'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags       = @('Windows', 'Monitoring', 'SelfHealing', 'ScheduledTask')
            LicenseUri = 'https://github.com/r4d1um/PowerShell-Library/blob/main/LICENSE'
            ProjectUri = 'https://github.com/r4d1um/PowerShell-Library'
        }
    }
}
