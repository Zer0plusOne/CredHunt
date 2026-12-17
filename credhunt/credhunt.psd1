@{
    RootModule        = 'credhunt.psm1'
    ModuleVersion     = '1.1.0'
    GUID              = '7c0e0a68-c775-4e42-9ba7-4e5e27ff5049'
    Author            = 'Guillermo Gomez Sanchez'
    Description       = 'PowerShell commands for finding plaintext credential indicators on authorized Windows systems.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @('Find-Credential')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData       = @{
        PSData = @{
            Tags       = @('Windows', 'Security', 'Credentials', 'T1552.001')
            LicenseUri = 'https://opensource.org/license/mit'
        }
    }
}
