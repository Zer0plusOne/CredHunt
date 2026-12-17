# credhunt-simple.ps1 — Searches for credential patterns and extracts usernames/passwords using regex
# Usage: powershell -ep bypass -File credhunt-simple.ps1

[CmdletBinding()]
param(
    [string[]]$Path = @(
        # PowerShell history and common user folders
        "$env:USERPROFILE\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
        "$env:USERPROFILE\Desktop",
        "$env:USERPROFILE\Documents",
        "$env:USERPROFILE\Downloads",

        # Developer and cloud tooling
        "$env:USERPROFILE\.git-credentials",
        "$env:USERPROFILE\.aws\credentials",
        "$env:USERPROFILE\.azure\accessTokens.json",
        "$env:USERPROFILE\.docker\config.json",
        "$env:USERPROFILE\.kube\config",
        "$env:USERPROFILE\.npmrc",
        "$env:USERPROFILE\.pypirc",
        "$env:USERPROFILE\.m2\settings.xml",
        "$env:USERPROFILE\.gradle\gradle.properties",
        "$env:APPDATA\NuGet\NuGet.Config",
        "$env:APPDATA\Code\User\settings.json",
        "$env:APPDATA\Code - Insiders\User\settings.json",
        "$env:APPDATA\Cursor\User\settings.json",

        # FTP clients
        "$env:APPDATA\FileZilla\sitemanager.xml",
        "$env:APPDATA\FileZilla\recentservers.xml",

        # Windows deployment and web-server configuration
        'C:\Windows\Panther',
        'C:\Windows\System32\Sysprep',
        'C:\Windows\System32\inetsrv\config',
        'C:\Windows\Microsoft.NET\Framework\v4.0.30319\Config\machine.config',
        'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config',
        'C:\Scripts',
        'C:\inetpub',
        'C:\Users\Public',

        # Common local web and automation stacks
        'C:\xampp',
        'C:\wamp',
        'C:\wamp64',
        'C:\Apache24',
        'C:\Jenkins',
        'C:\ProgramData\Jenkins\.jenkins',
        'C:\ProgramData\MySQL'
    ),
    [ValidateRange(0.01, 1024)]
    [double]$MaxFileSizeMB = 2,
    [string[]]$IncludeExtension = @(
        '.txt', '.ps1', '.psm1', '.psd1', '.xml', '.config', '.ini', '.inf',
        '.cmd', '.bat', '.log', '.json', '.yml', '.yaml', '.env', '.properties',
        '.conf', '.cnf'
    )
)

$patterns = @(
    'administrator',
    'admin_user',
    'username',
    '$username',
    '$user',
    'user id',
    'userid',
    'login',
    'password',
    '$password',
    'passwd',
    'passphrase',
    'pwd=',
    'secret',
    'client_secret',
    'client-secret',
    'api_key',
    'apikey',
    'api-key',
    'access_key',
    'secret_key',
    'private_key',
    'access_token',
    'refresh_token',
    'auth_token',
    'bearer ',
    'authorization:',
    'connectionString',
    'database_url',
    'User ID=',
    'UID=',
    'AccountKey=',
    'SharedAccessKey=',
    'aws_access_key_id',
    'aws_secret_access_key',
    'aws_session_token',
    'DefaultPassword',
    'AutoAdminLogon',
    'ghp_',
    'github_pat_',
    'glpat-',
    'xoxb-',
    'xoxp-',
    'BEGIN PRIVATE KEY',
    'BEGIN RSA PRIVATE KEY',
    'BEGIN OPENSSH PRIVATE KEY',
    'postgres://',
    'postgresql://',
    'mysql://',
    'mongodb://',
    'redis://',
    'ConvertTo-SecureString',
    '-AsPlainText',
    '-Credential',
    'PSCredential',
    'net use',
    'cmdkey /add',
    'runas',
    '/savecred'
)

$allowedExtensions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($extension in $IncludeExtension) {
    if ([string]::IsNullOrWhiteSpace($extension)) { continue }
    $normalized = if ($extension.StartsWith('.')) { $extension } else { ".$extension" }
    [void]$allowedExtensions.Add($normalized)
}

$seenFiles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$maximumBytes = [long]($MaxFileSizeMB * 1MB)
$searchPattern = '(?i)(?:' + (($patterns | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'

$rawHits = foreach ($path in $Path) {
    if ([string]::IsNullOrWhiteSpace($path)) { continue }
    $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) { continue }

    $files = if ($item.PSIsContainer) {
        Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Length -le $maximumBytes -and
                $allowedExtensions.Contains($_.Extension)
            }
    } else {
        @($item)
    }

    foreach ($file in $files) {
        if ($file.Length -gt $maximumBytes -or -not $seenFiles.Add($file.FullName)) { continue }
        Select-String -LiteralPath $file.FullName -Pattern $searchPattern -ErrorAction SilentlyContinue |
            ForEach-Object {
                [PSCustomObject]@{
                    File = $_.Path
                    Line = $_.LineNumber
                    Text = $_.Line.Trim()
                }
            }
    }
}

$rawHits = @($rawHits)

# ---- Raw summary (in case something does not match the parsing below) ----
Write-Host "`n=== RAW MATCHES ($($rawHits.Count)) ===" -ForegroundColor Cyan
$rawHits | Format-Table File, Line, @{N='Text';E={ if ($_.Text.Length -gt 120) { $_.Text.Substring(0,120)+'...' } else { $_.Text } }} -AutoSize -Wrap | Out-Host

# ---- Structured username/password extraction using regex ----
$userRegex = '(?i)(?<![\w.-])(?:\$\w*(?:user(?:name)?|login|uid)\w*|["'']?(?:username|user|login|userid|uid)["'']?)\s*[:=]\s*(?:["''](?<Quoted>[^"'']+)["'']|(?<Bare>[^\s;,&<>"'']+))'
$passRegex = '(?i)(?<![\w.-])(?:\$\w*(?:pass(?:word|wd|phrase)?|pwd)\w*|["'']?(?:password|passwd|passphrase|pwd)["'']?)\s*[:=]\s*(?:["''](?<Quoted>[^"'']+)["'']|(?<Bare>[^\s;,&<>"'']+))'

$credentials = foreach ($hit in $rawHits) {
    $userMatch = [regex]::Match($hit.Text, $userRegex)
    if ($userMatch.Success) {
        $value = if ($userMatch.Groups['Quoted'].Success) { $userMatch.Groups['Quoted'].Value } else { $userMatch.Groups['Bare'].Value }
        [PSCustomObject]@{ File = $hit.File; Line = $hit.Line; Type = 'Username'; Value = $value }
    }
    $passMatch = [regex]::Match($hit.Text, $passRegex)
    if ($passMatch.Success) {
        $value = if ($passMatch.Groups['Quoted'].Success) { $passMatch.Groups['Quoted'].Value } else { $passMatch.Groups['Bare'].Value }
        [PSCustomObject]@{ File = $hit.File; Line = $hit.Line; Type = 'Password'; Value = $value }
    }
}

$credentials = @($credentials | Sort-Object File, Line, Type, Value -Unique)

Write-Host "`n=== EXTRACTED CREDENTIALS ($($credentials.Count)) ===" -ForegroundColor Green
if ($credentials.Count -gt 0) {
    $credentials | Format-Table File, Line, Type, Value -AutoSize -Wrap | Out-Host
} else {
    Write-Host "No structured credentials were extracted (review the raw matches above)." -ForegroundColor Yellow
}
