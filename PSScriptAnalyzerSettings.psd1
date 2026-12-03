# SPDX-License-Identifier: MIT
# PSScriptAnalyzer settings for every script in this repository.
# Every excluded rule says why; keep it that way when adding one.
@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # The coloured [ OK ]/[FAIL] report is the point of the console output; it is also
        # captured by Start-Transcript, and -Json switches it off for machine use.
        'PSAvoidUsingWriteHost'

        # The engine's step wrappers (Invoke-Prepare, Invoke-Execute, Invoke-Main and the
        # script itself) declare SupportsShouldProcess only to pass -WhatIf on; the actual
        # ShouldProcess call is made once per task in Invoke-TaskList.
        'PSShouldProcess'

        # Small internal helpers (Stop-Spooler, Set-SpoolerStartMode, ...) are only called
        # from tasks that are already gated by ShouldProcess; giving each its own -WhatIf
        # would ask twice.
        'PSUseShouldProcessForStateChangingFunctions'

        # Plural nouns read better for functions that return lists
        # (Get-RawPrintJobs, Select-StuckJobs, Invoke-Checks).
        'PSUseSingularNouns'
    )
}
