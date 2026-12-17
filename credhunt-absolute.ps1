<#
.SYNOPSIS
    Finds, pairs, and optionally validates plaintext credentials on one host.

.DESCRIPTION
    Extends CredHunt with strictly local credential validation. Username and
    password findings are paired only when they appear in the same source and
    within MaxLineDistance lines. Validation uses the local Windows LogonUser
    API and is disabled unless -ValidateLocal is supplied.

    The script never connects to another host and rejects domain/UPN identities.
    It performs at most one authentication attempt per local username. Passwords
    are not printed or returned through -PassThru.

.PARAMETER Path
    Files or directories passed to Find-Credential. Module defaults are used
    when this parameter is omitted.

.PARAMETER MaxLineDistance
    Maximum distance between a username and password in the same file. The
    default is five lines. Registry autologon values are paired directly.

.PARAMETER ValidateLocal
    Attempt one local interactive logon for each unambiguous local candidate.
    Without this switch, the script performs discovery and pairing only.

.PARAMETER RunAsValidatedUser
    Run ScriptPath under one successfully validated identity. This requires
    -ValidateLocal and an explicit -ScriptPath.

.PARAMETER Username
    Select the validated local username used with -RunAsValidatedUser. It is
    required when more than one credential validates successfully.

.PARAMETER ScriptPath
    Local PowerShell script to start under the validated identity. UNC paths
    are rejected.

.PARAMETER Wait
    Wait for the child PowerShell process to exit.

.PARAMETER NoRegistry
    Skip the local Winlogon autologon registry values.

.PARAMETER PassThru
    Return sanitized result objects. Password values are never returned.

.EXAMPLE
    .\credhunt-absolute.ps1 -Path C:\Scripts

.EXAMPLE
    .\credhunt-absolute.ps1 -Path C:\Scripts -ValidateLocal

.EXAMPLE
    .\credhunt-absolute.ps1 -ValidateLocal -RunAsValidatedUser `
        -Username '.\audit-user' -ScriptPath .\audit.ps1 -Wait

.NOTES
    Authentication attempts can produce Windows 4624/4625 events and may
    contribute to account lockout. Use only with explicit authorization.
    Successful validation does not bypass UAC or grant additional privileges.
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [string[]]$Path,
    [ValidateRange(0, 100)]
    [int]$MaxLineDistance = 5,
    [switch]$ValidateLocal,
    [switch]$RunAsValidatedUser,
    [string]$Username,
    [string]$ScriptPath,
    [switch]$Wait,
    [switch]$NoRegistry,
    [switch]$PassThru
)

Set-StrictMode -Version Latest

function Resolve-LocalIdentity {
    param(
        [Parameter(Mandatory)]
        [string]$Identity
    )

    $value = $Identity.Trim()
    if ([string]::IsNullOrWhiteSpace($value)) {
        return [PSCustomObject]@{ Accepted = $false; User = $null; Display = $null; Reason = 'Empty username' }
    }

    if ($value.Contains('@')) {
        return [PSCustomObject]@{ Accepted = $false; User = $null; Display = $value; Reason = 'UPN identities are outside local-only scope' }
    }

    $domain = $null
    $user = $value
    if ($value -match '^(?<Domain>[^\\]+)\\(?<User>.+)$') {
        $domain = $Matches.Domain
        $user = $Matches.User
    }

    if ([string]::IsNullOrWhiteSpace($user) -or $user.Contains('\')) {
        return [PSCustomObject]@{ Accepted = $false; User = $null; Display = $value; Reason = 'Invalid local username' }
    }

    if ($domain -and $domain -notin @('.', 'localhost', $env:COMPUTERNAME)) {
        return [PSCustomObject]@{ Accepted = $false; User = $null; Display = $value; Reason = 'Domain identity rejected by local-only scope' }
    }

    [PSCustomObject]@{
        Accepted = $true
        User     = $user
        Display  = "$env:COMPUTERNAME\$user"
        Reason   = $null
    }
}

function Add-LocalLogonType {
    if ('CredHunt.NativeMethods' -as [type]) { return }

    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace CredHunt {
    public static class NativeMethods {
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool LogonUser(
            string username,
            string domain,
            string password,
            int logonType,
            int logonProvider,
            out IntPtr token);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr handle);
    }
}
'@
}

function Test-LocalCredential {
    param(
        [Parameter(Mandatory)]
        [string]$User,
        [Parameter(Mandatory)]
        [string]$Password
    )

    Add-LocalLogonType
    $token = [IntPtr]::Zero
    try {
        $valid = [CredHunt.NativeMethods]::LogonUser(
            $User,
            '.',
            $Password,
            2, # LOGON32_LOGON_INTERACTIVE
            0, # LOGON32_PROVIDER_DEFAULT
            [ref]$token
        )

        if ($valid) {
            return [PSCustomObject]@{ Status = 'Valid'; Detail = 'Local interactive logon succeeded' }
        }

        $errorCode = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        $knownErrors = @{
            1326 = @{ Status = 'Invalid'; Detail = 'Unknown username or incorrect password' }
            1330 = @{ Status = 'Restricted'; Detail = 'Password has expired' }
            1331 = @{ Status = 'Restricted'; Detail = 'Account is disabled' }
            1385 = @{ Status = 'Restricted'; Detail = 'Interactive logon is not granted' }
            1907 = @{ Status = 'Restricted'; Detail = 'Password must be changed before logon' }
        }

        if ($knownErrors.ContainsKey($errorCode)) {
            $known = $knownErrors[$errorCode]
            return [PSCustomObject]@{ Status = $known.Status; Detail = "$($known.Detail) (Win32 $errorCode)" }
        }

        $message = ([ComponentModel.Win32Exception]::new($errorCode)).Message
        [PSCustomObject]@{ Status = 'Error'; Detail = "$message (Win32 $errorCode)" }
    } finally {
        if ($token -ne [IntPtr]::Zero) {
            [void][CredHunt.NativeMethods]::CloseHandle($token)
        }
    }
}

if ($RunAsValidatedUser -and -not $ValidateLocal) {
    throw '-RunAsValidatedUser requires -ValidateLocal.'
}
if ($RunAsValidatedUser -and [string]::IsNullOrWhiteSpace($ScriptPath)) {
    throw '-RunAsValidatedUser requires an explicit -ScriptPath.'
}

$modulePath = Join-Path $PSScriptRoot 'credhunt\credhunt.psd1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
    throw "CredHunt module not found at: $modulePath"
}
Import-Module $modulePath -ErrorAction Stop

$findParameters = @{
    IncludeRegistry = -not $NoRegistry
    StructuredOnly  = $true
}
if ($PSBoundParameters.ContainsKey('Path')) {
    $findParameters.Path = $Path
}

$findings = @(Find-Credential @findParameters)
$candidatePairs = [System.Collections.Generic.List[object]]::new()

$groups = $findings | Group-Object -Property { "$($_.Source)`0$($_.Location)" }
foreach ($group in $groups) {
    $users = @($group.Group | Where-Object Type -eq 'Username')
    $passwords = @($group.Group | Where-Object Type -eq 'Password')

    foreach ($password in $passwords) {
        $nearbyUsers = if ($password.Source -eq 'Registry') {
            $users | ForEach-Object {
                [PSCustomObject]@{ Finding = $_; Distance = 0 }
            }
        } else {
            $users | Where-Object { $null -ne $_.Line -and $null -ne $password.Line } |
                ForEach-Object {
                    $distance = [Math]::Abs([int]$_.Line - [int]$password.Line)
                    if ($distance -le $MaxLineDistance) {
                        [PSCustomObject]@{ Finding = $_; Distance = $distance }
                    }
                }
        }

        $nearbyUsers = @($nearbyUsers | Sort-Object Distance)
        if ($nearbyUsers.Count -eq 0) {
            $candidatePairs.Add([PSCustomObject]@{
                UserName = $null; Password = $password.Value; Source = $password.Source
                Location = $password.Location; UserLine = $null; PasswordLine = $password.Line
                Distance = $null; Status = 'Unpaired'; Detail = 'No nearby username was found'
            })
            continue
        }

        $minimumDistance = $nearbyUsers[0].Distance
        $nearestUsers = @($nearbyUsers | Where-Object Distance -eq $minimumDistance)
        $distinctNearestNames = @($nearestUsers.Finding.Value | Sort-Object -Unique)
        if ($distinctNearestNames.Count -ne 1) {
            $candidatePairs.Add([PSCustomObject]@{
                UserName = $null; Password = $password.Value; Source = $password.Source
                Location = $password.Location; UserLine = $null; PasswordLine = $password.Line
                Distance = $minimumDistance; Status = 'Ambiguous'; Detail = 'Multiple equally close usernames were found'
            })
            continue
        }

        $selectedUser = $nearestUsers[0].Finding
        $identity = Resolve-LocalIdentity -Identity $selectedUser.Value
        $candidatePairs.Add([PSCustomObject]@{
            UserName    = $identity.Display
            LocalUser   = $identity.User
            Password    = $password.Value
            Source      = $password.Source
            Location    = $password.Location
            UserLine    = $selectedUser.Line
            PasswordLine = $password.Line
            Distance    = $minimumDistance
            Status      = if ($identity.Accepted) { 'Candidate' } else { 'SkippedNonLocal' }
            Detail      = if ($identity.Accepted) { 'Local candidate; not yet validated' } else { $identity.Reason }
        })
    }
}

# Never attempt the same local username/password combination twice.
$seenPairs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$deduplicatedPairs = foreach ($pair in $candidatePairs) {
    if ($pair.Status -ne 'Candidate') {
        $pair
        continue
    }
    $key = "$($pair.UserName)`0$($pair.Password)"
    if ($seenPairs.Add($key)) {
        $pair
    }
}
$candidatePairs = [System.Collections.Generic.List[object]]@($deduplicatedPairs)

# Select at most one password candidate per username. Ties are not attempted.
foreach ($userGroup in @($candidatePairs | Where-Object Status -eq 'Candidate' | Group-Object UserName)) {
    $ordered = @($userGroup.Group | Sort-Object Distance)
    if ($ordered.Count -le 1) { continue }

    $bestDistance = $ordered[0].Distance
    $best = @($ordered | Where-Object Distance -eq $bestDistance)
    if ($best.Count -gt 1) {
        foreach ($pair in $ordered) {
            $pair.Status = 'Ambiguous'
            $pair.Detail = 'Multiple password candidates have equal confidence; no authentication attempted'
        }
    } else {
        foreach ($pair in $ordered | Select-Object -Skip 1) {
            $pair.Status = 'SkippedLowerConfidence'
            $pair.Detail = 'A closer password candidate was selected for this username'
        }
    }
}

if ($ValidateLocal) {
    foreach ($pair in $candidatePairs | Where-Object Status -eq 'Candidate') {
        if ($PSCmdlet.ShouldProcess($pair.UserName, 'Validate one credential candidate using local interactive logon')) {
            $validation = Test-LocalCredential -User $pair.LocalUser -Password $pair.Password
            $pair.Status = $validation.Status
            $pair.Detail = $validation.Detail
        } else {
            $pair.Status = 'WhatIf'
            $pair.Detail = 'Authentication was not attempted'
        }
    }
}

$safeResults = @($candidatePairs | ForEach-Object {
    [PSCustomObject]@{
        UserName    = $_.UserName
        Source      = $_.Source
        Location    = $_.Location
        UserLine    = $_.UserLine
        PasswordLine = $_.PasswordLine
        Distance    = $_.Distance
        Status      = $_.Status
        Detail      = $_.Detail
    }
})

Write-Host "`n=== Local credential candidates ($($safeResults.Count)) ===" -ForegroundColor Cyan
if ($safeResults.Count -gt 0) {
    $safeResults | Format-Table UserName, Source, Location, UserLine, PasswordLine, Distance, Status, Detail -AutoSize -Wrap |
        Out-Host
} else {
    Write-Host 'No username/password candidates could be paired.' -ForegroundColor DarkGray
}

if (-not $ValidateLocal) {
    Write-Host "`nDiscovery only. Supply -ValidateLocal to perform local authentication checks." -ForegroundColor Yellow
}

if ($RunAsValidatedUser) {
    $resolvedScript = Resolve-Path -LiteralPath $ScriptPath -ErrorAction Stop
    if ($resolvedScript.Provider.Name -ne 'FileSystem' -or $resolvedScript.Path.StartsWith('\\')) {
        throw 'ScriptPath must be a local filesystem path; UNC paths are not allowed.'
    }
    if ([IO.Path]::GetExtension($resolvedScript.Path) -ne '.ps1') {
        throw 'ScriptPath must point to a PowerShell .ps1 file.'
    }

    $validPairs = @($candidatePairs | Where-Object Status -eq 'Valid')
    if (-not [string]::IsNullOrWhiteSpace($Username)) {
        $requestedIdentity = Resolve-LocalIdentity -Identity $Username
        if (-not $requestedIdentity.Accepted) {
            throw "The requested username is not local: $($requestedIdentity.Reason)"
        }
        $validPairs = @($validPairs | Where-Object UserName -eq $requestedIdentity.Display)
    }

    if ($validPairs.Count -eq 0) {
        throw 'No successfully validated local credential matched the requested username.'
    }
    if ($validPairs.Count -gt 1) {
        throw 'More than one local credential validated successfully. Select one with -Username.'
    }

    $selectedPair = $validPairs[0]
    if ($PSCmdlet.ShouldProcess($selectedPair.UserName, "Start local script '$($resolvedScript.Path)' under this identity")) {
        $securePassword = ConvertTo-SecureString $selectedPair.Password -AsPlainText -Force
        $credential = [Management.Automation.PSCredential]::new($selectedPair.UserName, $securePassword)
        $processParameters = @{
            FilePath         = Join-Path $PSHOME 'powershell.exe'
            ArgumentList     = @('-NoLogo', '-NoProfile', '-File', ('"{0}"' -f $resolvedScript.Path))
            Credential       = $credential
            LoadUserProfile  = $true
            WorkingDirectory = Split-Path -Parent $resolvedScript.Path
            PassThru         = $true
        }
        if ($Wait) { $processParameters.Wait = $true }

        $process = Start-Process @processParameters
        Write-Host "Started PID $($process.Id) as $($selectedPair.UserName)." -ForegroundColor Green
        if ($Wait) {
            Write-Host "Child process exit code: $($process.ExitCode)" -ForegroundColor Green
        }
    }
}

if ($PassThru) {
    $safeResults
}

# Remove direct references as soon as the script has finished using them.
$findings = $null
$candidatePairs = $null
