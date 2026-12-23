# SPDX-License-Identifier: MIT
BeforeAll {
    . (Join-Path $PSScriptRoot '../Invoke-AdGroupMembers.ps1')

    function New-FakeGroup ($Name, $Rid, $Member = @()) {
        [pscustomobject]@{ Name = $Name; DistinguishedName = "CN=$Name,DC=example,DC=test"; SID = "S-1-5-21-1-2-3-$Rid"; ObjectClass = 'group'; member = $Member }
    }
    function New-FakeUser ($Name, $Flags = 512) {
        [pscustomobject]@{ Name = $Name; DistinguishedName = "CN=$Name,DC=example,DC=test"; ObjectClass = 'user'; sAMAccountName = $Name.ToLower(); userAccountControl = $Flags }
    }
    function Invoke-Json ($Group, [switch]$DirectOnly, $Csv, [switch]$PreflightOnly) {
        Invoke-AdGroupReport $Group $DirectOnly $null $Csv $true $PreflightOnly $false | ConvertFrom-Json
    }
}

Describe 'AdGroupMembers' {
    BeforeEach {
        # Top holds Ann and Sub; Sub holds Ann, Bob (disabled) and Top again (a loop).
        $script:Groups = @{ Top = (New-FakeGroup 'Top' 1001); Sub = (New-FakeGroup 'Sub' 1002) }
        $script:Members = @{
            '1001' = @((New-FakeUser 'Ann'), $script:Groups.Sub)
            '1002' = @((New-FakeUser 'Ann'), (New-FakeUser 'Bob' 514), $script:Groups.Top)
        }
        Mock Test-AdModule { $true }
        Mock Get-RawAdGroup {
            $key = if ($Identity -match '^CN=([^,]+)') { $Matches[1] } else { $Identity }
            if (!$script:Groups.ContainsKey($key)) { throw 'not found' }
            $script:Groups[$key]
        }
        Mock Get-RawAdMembers { if ($Filter -match 'primaryGroupID=(\d+)') { $script:Members[$Matches[1]] } }
    }

    It 'escapes special characters in the LDAP filter' {
        ConvertTo-LdapValue 'CN=A\, (B)*' | Should -Be 'CN=A\5c, \28B\29\2a'
    }
    It 'asks for normal and primary group members' {
        Get-AdMemberFilter (New-FakeGroup 'Top' 513) | Should -Be '(|(memberOf=CN=Top,DC=example,DC=test)(primaryGroupID=513))'
    }
    It 'reads a name with an escaped comma from a distinguished name' {
        Get-NameFromDn 'CN=Doe\, Jane,OU=X,DC=example,DC=test' | Should -Be 'Doe, Jane'
    }
    It 'follows nested groups, survives a loop and lists everyone once' {
        $data = Invoke-Json 'Top'
        $data.ExitCode | Should -Be 0
        $data.Mask | Should -Be 15
        @($data.Members.Name | Sort-Object) | Should -Be @('Ann', 'Bob', 'Sub')
        ($data.Members | Where-Object Name -eq 'Ann').Via | Should -Be ''
        $bob = $data.Members | Where-Object Name -eq 'Bob'
        $bob.Via | Should -Be 'Sub'
        $bob.Enabled | Should -BeFalse
        ($data.Members | Where-Object Name -eq 'Sub').Enabled | Should -BeNullOrEmpty
    }
    It 'lists only direct members with -DirectOnly' {
        $data = Invoke-Json 'Top' -DirectOnly
        @($data.Members.Name | Sort-Object) | Should -Be @('Ann', 'Sub')
        Should -Invoke Get-RawAdMembers -Times 1 -Exactly
    }
    It 'reports members it cannot resolve instead of dropping them (exit 40)' {
        $script:Groups.Sub.member = @('CN=Eve,DC=other,DC=test', 'CN=Bob,DC=example,DC=test')
        $data = Invoke-Json 'Top'
        $data.ExitCode | Should -Be 40
        $eve = @($data.Members | Where-Object Type -eq 'Unresolved')
        $eve.Count | Should -Be 1
        $eve[0].Name | Should -Be 'Eve'
        $eve[0].Via | Should -Be 'Sub'
    }
    It 'accepts an empty group' {
        $script:Members['1001'] = @()
        $data = Invoke-Json 'Top'
        $data.ExitCode | Should -Be 0
        $data.Count | Should -Be 0
    }
    It 'ends with 10 when the module, the group or the name is missing' {
        (Invoke-Json 'Nobody').ExitCode | Should -Be 10
        (Invoke-Json '').ExitCode | Should -Be 10
        Mock Test-AdModule { $false }
        (Invoke-Json 'Top').ExitCode | Should -Be 10
    }
    It 'ends with 40 when reading the members fails' {
        Mock Get-RawAdMembers { throw 'server gone' }
        (Invoke-Json 'Top').ExitCode | Should -Be 40
    }
    It 'reads no members with -PreflightOnly' {
        (Invoke-Json 'Top' -PreflightOnly).ExitCode | Should -Be 0
        Should -Invoke Get-RawAdMembers -Times 0 -Exactly
    }
    It 'writes a CSV once and never replaces it' {
        $csv = Join-Path $TestDrive 'm.csv'
        (Invoke-Json 'Top' -Csv $csv).ExitCode | Should -Be 0
        @(Import-Csv -LiteralPath $csv -UseCulture).Count | Should -Be 3
        $before = Get-Content -LiteralPath $csv -Raw
        (Invoke-Json 'Top' -Csv $csv).ExitCode | Should -Be 40
        Get-Content -LiteralPath $csv -Raw | Should -Be $before
        (Invoke-Json 'Top' -Csv 'relative.csv').ExitCode | Should -Be 40
    }
    It 'prints the screen without errors' {
        { Invoke-AdGroupReport 'Top' $false $null $null $false $false $false 6>$null } | Should -Not -Throw
        $script:AdExit | Should -Be 0
    }
}
