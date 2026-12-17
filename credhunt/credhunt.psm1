Set-StrictMode -Version Latest

$script:DefaultExtensions = @(
    '.txt', '.ps1', '.psm1', '.psd1', '.xml', '.config', '.ini', '.inf',
    '.cmd', '.bat', '.log', '.json', '.yml', '.yaml', '.env', '.properties',
    '.conf', '.cnf'
)

$script:RegexOptions = [Text.RegularExpressions.RegexOptions]::IgnoreCase -bor
    [Text.RegularExpressions.RegexOptions]::CultureInvariant -bor
    [Text.RegularExpressions.RegexOptions]::Compiled
$script:RegexTimeout = [TimeSpan]::FromMilliseconds(250)

$keywordPatternParts = @(
    '["'']?(?:username|user|login|userid|uid|client[_-]?id)["'']?\s*[:=]',
    '["'']?(?:password|passwd|passphrase|pwd)["'']?\s*[:=]',
    '["'']?(?:secret|client[_-]?secret|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|account[_-]?key)["'']?\s*[:=]',
    '["'']?(?:access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token)["'']?\s*[:=]',
    '<(?:username|user|login|userid|uid|password|passwd|passphrase|pwd|secret|clientSecret|apiKey|accessToken|refreshToken)>',
    '(?:key|name)\s*=\s*["''](?:username|user|login|userid|uid|password|passwd|passphrase|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token)["'']',
    '(?:authorization\s*:|bearer\s+[A-Za-z0-9._~+\/-]+)',
    '-AsPlainText',
    'ConvertTo-SecureString',
    '\bPSCredential\b',
    '\bnet\s+use\b.*\/user:',
    '\bnet\s+user\b.*\/add',
    '\bcmdkey\b.*\/add:',
    '\brunas\b.*\/savecred',
    'AutoAdminLogon',
    'DefaultPassword',
    '(?:connectionString|database[_-]?url|AccountKey|SharedAccessKey)\s*[:=]',
    'User\s+ID\s*=',
    'UID\s*=',
    'aws_(?:access_key_id|secret_access_key|session_token)',
    '(?:ghp_|github_pat_|glpat-|xox[baprs]-)[A-Za-z0-9_-]+',
    '-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----',
    '(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/'
)
$combinedKeywordPattern = ($keywordPatternParts | ForEach-Object { "(?:$_)" }) -join '|'
$script:KeywordRegex = [regex]::new($combinedKeywordPattern, $script:RegexOptions, $script:RegexTimeout)

$credentialPatternStrings = @(
    '\$(?<Name>\w*(?:user(?:name)?|login|uid|pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\w*)\s*=\s*["''](?<Value>[^"'']+)["'']',
    '(?<![\w.-])["'']?(?<Name>username|user|login|userid|uid|user\s*id|client[_-]?id|password|passwd|passphrase|pwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|account[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|aws_access_key_id|aws_secret_access_key|aws_session_token)["'']?\s*[:=]\s*["''](?<Value>[^"'']+)["'']',
    '(?<![\w.-])["'']?(?<Name>username|user|login|userid|uid|user\s*id|client[_-]?id|password|passwd|passphrase|pwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|account[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|aws_access_key_id|aws_secret_access_key|aws_session_token)["'']?\s*[:=]\s*(?<Value>[^\s;,&<>"'']+)',
    '<(?<Name>username|user|login|userid|uid|password|passwd|passphrase|pwd|secret|clientSecret|apiKey|accessToken|refreshToken)>\s*(?<Value>[^<]+)\s*</\k<Name>>',
    '(?:key|name)\s*=\s*["''](?<Name>username|user|login|userid|uid|password|passwd|passphrase|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token)["'']\s+value\s*=\s*["''](?<Value>[^"'']+)["'']',
    '(?<Name>User\s*ID|UID|Password|Pwd|AccountKey|SharedAccessKey)\s*=\s*(?<Value>[^;"'']+)',
    'ConvertTo-SecureString\s+["''](?<Value>[^"'']+)["'']\s+-AsPlainText',
    '(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/(?<UriUsername>[^:\/@\s]+):',
    '(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\/@\s]+:(?<UriPassword>[^@\s]+)@',
    'Authorization\s*:\s*Bearer\s+(?<BearerToken>[A-Za-z0-9._~+\/-]+)',
    '(?<KnownToken>(?:ghp_|github_pat_|glpat-|xox[baprs]-)[A-Za-z0-9_-]+)'
)
$script:CredentialRegexes = @(
    foreach ($pattern in $credentialPatternStrings) {
        [regex]::new($pattern, $script:RegexOptions, $script:RegexTimeout)
    }
)

function Get-DefaultCredHuntPath {
    $historyPath = try {
        (Get-PSReadLineOption -ErrorAction Stop).HistorySavePath
    } catch {
        "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    }

    @(
        $historyPath
        "$env:USERPROFILE\Desktop"
        "$env:USERPROFILE\Documents"
        "$env:USERPROFILE\Downloads"
        "$env:USERPROFILE\.git-credentials"
        "$env:USERPROFILE\.aws\credentials"
        "$env:USERPROFILE\.azure\accessTokens.json"
        "$env:USERPROFILE\.docker\config.json"
        "$env:USERPROFILE\.kube\config"
        "$env:USERPROFILE\.npmrc"
        "$env:USERPROFILE\.pypirc"
        "$env:USERPROFILE\.m2\settings.xml"
        "$env:USERPROFILE\.gradle\gradle.properties"
        "$env:APPDATA\NuGet\NuGet.Config"
        "$env:APPDATA\FileZilla\sitemanager.xml"
        "$env:APPDATA\FileZilla\recentservers.xml"
        'C:\Windows\Panther'
        'C:\Windows\System32\Sysprep'
        'C:\Windows\System32\inetsrv\config'
        'C:\Scripts'
        'C:\inetpub'
        'C:\xampp'
        'C:\wamp'
        'C:\wamp64'
        'C:\Apache24'
        'C:\Jenkins'
        'C:\ProgramData\Jenkins\.jenkins'
        'C:\ProgramData\MySQL'
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
}

function Get-CredHuntFile {
    param(
        [Parameter(Mandatory)]
        [string[]]$Path,
        [Parameter(Mandatory)]
        [long]$MaximumBytes,
        [Parameter(Mandatory)]
        [string[]]$IncludeExtension
    )

    $allowedExtensions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($extension in $IncludeExtension) {
        if ([string]::IsNullOrWhiteSpace($extension)) { continue }
        $normalized = if ($extension.StartsWith('.')) { $extension } else { ".$extension" }
        [void]$allowedExtensions.Add($normalized)
    }

    $seenFiles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($root in $Path) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        $item = Get-Item -LiteralPath $root -Force -ErrorAction SilentlyContinue
        if ($null -eq $item) { continue }

        if (-not $item.PSIsContainer) {
            if ($item.Length -le $MaximumBytes -and $seenFiles.Add($item.FullName)) { $item }
            continue
        }

        Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Length -le $MaximumBytes -and
                $allowedExtensions.Contains($_.Extension) -and
                $seenFiles.Add($_.FullName)
            }
    }
}

function Get-CredentialValueFromText {
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Text
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($regex in $script:CredentialRegexes) {
        foreach ($match in $regex.Matches($Text)) {
            if ($match.Groups['UriUsername'].Success) {
                $name = 'UriUsername'
                $value = $match.Groups['UriUsername'].Value
            } elseif ($match.Groups['UriPassword'].Success) {
                $name = 'UriPassword'
                $value = $match.Groups['UriPassword'].Value
            } elseif ($match.Groups['BearerToken'].Success) {
                $name = 'BearerToken'
                $value = $match.Groups['BearerToken'].Value
            } elseif ($match.Groups['KnownToken'].Success) {
                $name = 'KnownToken'
                $value = $match.Groups['KnownToken'].Value
            } else {
                $name = if ($match.Groups['Name'].Success) {
                    $match.Groups['Name'].Value.TrimStart('$').Trim()
                } else {
                    'SecureString'
                }
                $value = $match.Groups['Value'].Value
            }

            $value = $value.Trim()
            if ([string]::IsNullOrWhiteSpace($value)) { continue }

            $type = if ($name -match 'user|login|uid|client[_-]?id') {
                'Username'
            } elseif ($name -match 'pass|pwd|securestring') {
                'Password'
            } elseif ($name -match 'token|authorization') {
                'Token'
            } else {
                'Secret'
            }

            if ($seen.Add("$type`0$name`0$value")) {
                [PSCustomObject]@{ Type = $type; Name = $name; Value = $value }
            }
        }
    }
}

function Find-Credential {
    <#
    .SYNOPSIS
        Finds plaintext credential indicators in text files and Winlogon values.

    .DESCRIPTION
        Streams text files through precompiled patterns and returns reusable
        objects. Directory scans are restricted to text-oriented extensions;
        explicitly supplied files bypass the extension filter.

    .PARAMETER RawOnly
        Return raw keyword matches only and skip structured extraction/registry.

    .PARAMETER StructuredOnly
        Return structured file and registry findings without raw-match objects.
    #>
    [CmdletBinding()]
    param(
        [string[]]$Path,
        [ValidateRange(0.01, 1024)]
        [double]$MaxFileSizeMB = 2,
        [string[]]$IncludeExtension = $script:DefaultExtensions,
        [bool]$IncludeRegistry = $true,
        [switch]$RawOnly,
        [switch]$StructuredOnly
    )

    if ($RawOnly -and $StructuredOnly) {
        throw '-RawOnly and -StructuredOnly cannot be used together.'
    }
    if (-not $PSBoundParameters.ContainsKey('Path')) {
        $Path = Get-DefaultCredHuntPath
    }

    $maximumBytes = [long]($MaxFileSizeMB * 1MB)
    $rawMatches = [System.Collections.Generic.List[object]]::new()

    foreach ($file in Get-CredHuntFile -Path $Path -MaximumBytes $maximumBytes -IncludeExtension $IncludeExtension) {
        try {
            $lineNumber = 0
            foreach ($line in [IO.File]::ReadLines($file.FullName)) {
                $lineNumber++
                if (-not $script:KeywordRegex.IsMatch($line)) { continue }

                $rawMatches.Add([PSCustomObject]@{
                    RecordType = 'RawMatch'
                    Source     = 'File'
                    Location   = $file.FullName
                    Line       = $lineNumber
                    Type       = 'Keyword'
                    Name       = $null
                    Value      = $null
                    Match      = $line.Trim()
                })
            }
        } catch {
            Write-Verbose "Could not scan '$($file.FullName)': $($_.Exception.Message)"
        }
    }

    if (-not $StructuredOnly) { $rawMatches }
    if ($RawOnly) { return }

    $seenStructured = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($hit in $rawMatches) {
        foreach ($credential in Get-CredentialValueFromText -Text $hit.Match) {
            $key = "$($hit.Location)`0$($hit.Line)`0$($credential.Type)`0$($credential.Name)`0$($credential.Value)"
            if (-not $seenStructured.Add($key)) { continue }

            [PSCustomObject]@{
                RecordType = 'Credential'
                Source     = 'File'
                Location   = $hit.Location
                Line       = $hit.Line
                Type       = $credential.Type
                Name       = $credential.Name
                Value      = $credential.Value
                Match      = $hit.Match
            }
        }
    }

    if ($IncludeRegistry) {
        $registryPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $properties = Get-ItemProperty -LiteralPath $registryPath -ErrorAction SilentlyContinue
        if ($null -ne $properties) {
            foreach ($entry in @(
                @{ Property = 'DefaultUserName'; Type = 'Username' },
                @{ Property = 'DefaultPassword'; Type = 'Password' }
            )) {
                $property = $properties.PSObject.Properties[$entry.Property]
                if ($null -eq $property -or [string]::IsNullOrWhiteSpace([string]$property.Value)) { continue }

                [PSCustomObject]@{
                    RecordType = 'Credential'
                    Source     = 'Registry'
                    Location   = $registryPath
                    Line       = $null
                    Type       = $entry.Type
                    Name       = $entry.Property
                    Value      = [string]$property.Value
                    Match      = $null
                }
            }
        }
    }
}

Export-ModuleMember -Function Find-Credential
