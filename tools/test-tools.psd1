# SPDX-License-Identifier: MIT
# Pinned versions of the test tools. tools/Install-TestTools.ps1 installs exactly these into
# .tools/Modules; CI caches that folder with this file's hash as the key, so changing a
# version here is the only thing that makes CI download them again.
@{
    Modules = @(
        @{ Name = 'Pester';           Version = '5.7.1'  }
        @{ Name = 'PSScriptAnalyzer'; Version = '1.23.0' }
    )
}
