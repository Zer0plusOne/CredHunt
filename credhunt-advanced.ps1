<#
.SYNOPSIS
    Produces a formatted CredHunt report with optional CSV export.

.DESCRIPTION
    Uses the shared CredHunt module, so scanning, filtering, extraction, and
    registry behavior remain consistent with credhunt-absolute.ps1.

.PARAMETER Path
    Files or directories to scan. Module defaults are used when omitted.

.PARAMETER MaxFileSizeMB
    Skip files larger than this value. The default is 2 MB.

.PARAMETER IncludeExtension
    Text-file extensions considered during directory scans. Explicit file paths
    are scanned regardless of extension.

.PARAMETER OutCsv
    Optional destination for structured findings.

.PARAMETER IncludeRawInCsv
    Include raw matches in the CSV in addition to structured findings.

.PARAMETER NoRegistry
    Skip local Winlogon autologon values.

.PARAMETER PassThru
    Return finding objects after displaying the report.

.EXAMPLE
    .\credhunt-advanced.ps1 -Path C:\inetpub,C:\Scripts -OutCsv .\findings.csv
#>

[CmdletBinding()]
param(
    [string[]]$Path,
    [ValidateRange(0.01, 1024)]
    [double]$MaxFileSizeMB = 2,
    [string[]]$IncludeExtension = @(
        '.txt', '.ps1', '.psm1', '.psd1', '.xml', '.config', '.ini', '.inf',
        '.cmd', '.bat', '.log', '.json', '.yml', '.yaml', '.env', '.properties',
        '.conf', '.cnf'
    ),
    [string]$OutCsv,
    [switch]$IncludeRawInCsv,
    [switch]$NoRegistry,
    [switch]$PassThru
)

$modulePath = Join-Path $PSScriptRoot 'credhunt\credhunt.psd1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
    throw "CredHunt module not found at: $modulePath"
}
Import-Module $modulePath -ErrorAction Stop

$scanParameters = @{
    MaxFileSizeMB    = $MaxFileSizeMB
    IncludeExtension = $IncludeExtension
    IncludeRegistry  = -not $NoRegistry
}
if ($PSBoundParameters.ContainsKey('Path')) {
    $scanParameters.Path = $Path
}

$results = @(Find-Credential @scanParameters)
$rawMatches = @($results | Where-Object RecordType -eq 'RawMatch')
$structured = @($results | Where-Object RecordType -eq 'Credential')

Write-Host "`n=== Raw keyword matches ($($rawMatches.Count)) ===" -ForegroundColor Cyan
if ($rawMatches.Count -gt 0) {
    $rawMatches | Select-Object Location, Line, @{
        Name = 'Match'
        Expression = {
            if ($_.Match.Length -gt 200) { $_.Match.Substring(0, 200) + '...' } else { $_.Match }
        }
    } | Format-Table -AutoSize -Wrap | Out-Host
} else {
    Write-Host 'No raw keyword matches were found.' -ForegroundColor DarkGray
}

Write-Host "`n=== Structured credential findings ($($structured.Count)) ===" -ForegroundColor Green
if ($structured.Count -gt 0) {
    $structured | Select-Object Source, Location, Line, Type, Name, Value |
        Format-Table -AutoSize -Wrap | Out-Host
} else {
    Write-Host 'No structured credential values were extracted.' -ForegroundColor DarkGray
}

if ($OutCsv) {
    $exportResults = @(if ($IncludeRawInCsv) { $results } else { $structured })
    if ($exportResults.Count -gt 0) {
        $exportResults | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8
        Write-Host "`nResults exported to $OutCsv" -ForegroundColor Yellow
    } else {
        Write-Warning 'No results were available to export; no CSV file was created.'
    }
}

if ($PassThru) {
    $results
}
