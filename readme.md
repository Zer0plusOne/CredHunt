# CredHunt

CredHunt is a Red Team-oriented PowerShell toolkit for fast, targeted discovery
of plaintext credential material on Windows hosts. It checks scripts,
configuration files, PowerShell history, unattended-installation files, IIS
connection strings, Winlogon autologon values, and common developer and cloud
tooling locations.

## Origin and purpose

The original `credhunt-simple.ps1` was developed during an authorized Windows
penetration test. At that point in the engagement, I needed a faster way to
identify credentials that could support the local privilege-escalation process
without waiting for a much broader host-enumeration tool to finish. What began
as a focused field script was later expanded into the Advanced, Absolute, and
module-based versions included in this repository.

CredHunt has therefore not been built only as a theoretical proof of concept.
Its core workflow was used and tested successfully in a realistic penetration
testing environment against a Windows target. The current versions preserve
that practical focus while adding broader detection, structured results,
performance improvements, reporting, and strictly local credential validation.

The primary audience is Red Team operators and penetration testers performing
authorized local reconnaissance, credential discovery, and privilege
escalation assessment on a Windows host. CredHunt is intentionally scoped to
the current machine: it does not automate SMB, WinRM, WMI, RDP, spraying, or
lateral movement. Decisions about using a discovered credential beyond the
host remain with the operator.

The same capabilities also have clear Blue Team applications. Defenders can
use CredHunt to audit endpoints for exposed secrets, verify hardening work,
identify unsafe deployment practices, and reproduce the credential-discovery
view available to an attacker.

Credential discovery maps to MITRE ATT&CK
[T1552.001: Unsecured Credentials in Files](https://attack.mitre.org/techniques/T1552/001/).

> Use CredHunt only on systems where you have explicit authorization. Findings
> and exported reports can contain working secrets; handle them as sensitive
> data and remove them when the assessment is complete.

## Components

| Component | Purpose |
|---|---|
| [`credhunt-simple.ps1`](credhunt-simple.ps1) | Standalone scanner with a combined search pattern, extension filtering, and basic username/password extraction. |
| [`credhunt-advanced.ps1`](credhunt-advanced.ps1) | Formatted module-based reporting, configurable extensions, registry checks, CSV export, and pipeline output. |
| [`credhunt-absolute.ps1`](credhunt-absolute.ps1) | Local-only pairing and opt-in validation of discovered credentials, with optional execution under one validated local identity. |
| [`credhunt/`](credhunt) | Importable module exposing `Find-Credential` and returning reusable PowerShell objects. |

The module directory scanner only opens common text-based extensions by default.
Explicitly supplied files are scanned regardless of their extension. Files over
2 MB are skipped unless `-MaxFileSizeMB` is changed.

## Quick start

```powershell
# Quick standalone scan using common locations
.\credhunt-simple.ps1

# Scan selected paths and export structured file/registry findings
.\credhunt-advanced.ps1 -Path 'C:\inetpub','C:\Scripts' -OutCsv .\findings.csv

# Include raw matches in the export and return objects to the pipeline
.\credhunt-advanced.ps1 -Path 'C:\inetpub' -OutCsv .\findings.csv `
    -IncludeRawInCsv -PassThru
```

## Local credential validation

`credhunt-absolute.ps1` pairs usernames and passwords found in the same source.
File findings must be within five lines by default; Winlogon registry values are
paired directly. Discovery is the default and does not attempt authentication:

```powershell
# Discover and pair candidates without authenticating
.\credhunt-absolute.ps1 -Path 'C:\Scripts'

# Perform at most one local interactive-logon attempt per unambiguous username
.\credhunt-absolute.ps1 -Path 'C:\Scripts' -ValidateLocal

# Preview authentication attempts without performing them
.\credhunt-absolute.ps1 -Path 'C:\Scripts' -ValidateLocal -WhatIf

# Run a local script under one successfully validated local identity
.\credhunt-absolute.ps1 -ValidateLocal -RunAsValidatedUser `
    -Username '.\audit-user' -ScriptPath .\audit.ps1 -Wait
```

The validator rejects UPN and domain identities, UNC script paths, ambiguous
pairs, and multiple equally likely passwords for the same user. It never uses
SMB, WinRM, WMI, RDP, or any remote target. Passwords are not printed or
included in `-PassThru` results.

Local validation uses Windows interactive logon semantics. It can generate
4624/4625 security events and contribute to account lockout. A successful check
does not bypass UAC, elevate the token, or prove that the account is an
administrator.

## Module usage

```powershell
Import-Module .\credhunt\credhunt.psd1

# Results include raw matches and structured credential findings
Find-Credential -Path 'C:\inetpub'

# Work only with extracted password values
Find-Credential -Path 'C:\inetpub' |
    Where-Object { $_.RecordType -eq 'Credential' -and $_.Type -eq 'Password' }

# Return raw keyword matches only
Find-Credential -Path 'C:\Scripts' -RawOnly |
    Export-Csv .\raw-matches.csv -NoTypeInformation

# Skip raw-match objects when only extracted findings are needed
Find-Credential -Path 'C:\Scripts' -StructuredOnly
```

`Find-Credential` returns a consistent object schema:

| Property | Meaning |
|---|---|
| `RecordType` | `RawMatch` or `Credential` |
| `Source` | `File` or `Registry` |
| `Location` | Full file path or registry key |
| `Line` | File line number, when applicable |
| `Type` | `Keyword`, `Username`, `Password`, `Secret`, or `Token` |
| `Name` | Matched key or variable name |
| `Value` | Extracted credential value |
| `Match` | Original matching line (console display is truncated to 200 characters) |

Structured extraction recognizes common PowerShell assignments, key/value
files, JSON, XML elements and attributes, connection strings, database URIs,
cloud keys, API secrets, Bearer tokens, known token prefixes, and plaintext
`ConvertTo-SecureString` usage. Raw matches also detect private-key headers and
credential-bearing commands. They are retained because no generic parser can
reliably understand every application-specific configuration format.

The shared engine compiles its regular expressions once per module import,
streams files line by line, deduplicates overlapping paths, and filters file
extensions before opening content. Advanced and Absolute both reuse this engine
instead of maintaining separate scanners.

## PowerShell quoting pitfall

Patterns containing a literal PowerShell variable must use single-quoted
strings. In a double-quoted string, PowerShell expands `$username` before the
regular expression engine sees it:

```powershell
# Wrong: $username is expanded by PowerShell
$bad = "\$username\s*="

# Correct: the dollar sign remains part of the regex
$good = '\$username\s*='
```

## Limitations

- The simple, advanced, and module interfaces report possible secrets without
  validation. Validation is isolated behind `credhunt-absolute.ps1 -ValidateLocal`.
- Encoded, encrypted, obfuscated, or application-specific formats may only
  appear as raw matches or may not be detected.
- Access-denied files are skipped.
- Keyword-based detection can produce false positives, especially in source
  code and documentation.

## License

Released under the [MIT License](license).
