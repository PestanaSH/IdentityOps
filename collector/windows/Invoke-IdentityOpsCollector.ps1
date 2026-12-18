<#
.SYNOPSIS
    IdentityOps read-only Active Directory collector -- INTERFACE STUB (NOT IMPLEMENTED, NOT VALIDATED).

.DESCRIPTION
    *** STATUS: STUB. This script does NOT connect to Active Directory and does NOT produce data. ***

    It defines the parameters, the attribute allow-list and the output mapping of the future
    collector, so that the interface can be reviewed. The collection functions deliberately throw.
    Real collection must be implemented and then validated in an AUTHORISED test environment
    before anyone relies on it. See collector/README.md.

    Design constraints for the real implementation:
      * Read-only LDAP queries (search operations only). No modify, add, delete or rename operations.
      * LDAPS (636) or LDAP with StartTLS / signing+sealing. Never simple bind in clear text.
      * A dedicated, least-privilege, non-administrative account. Default authenticated-user read is
        enough for every attribute in the allow-list.
      * Request ONLY the attributes in $UserAttributes / $GroupAttributes / $ComputerAttributes.
        Never request unicodePwd, ntPwdHistory, supplementalCredentials, ms-Mcs-AdmPwd, msLAPS-*,
        or any other secret-bearing attribute.
      * Never log credentials. Do not write the credential to disk.
      * Output must validate against collector/contract/collection-v1.schema.json.
      * Upload is an explicit operator action (POST /api/v1/assessments/import), never automatic.

.PARAMETER Server
    Domain controller FQDN to query (e.g. dc01.corp.example).

.PARAMETER SearchBase
    One or more base DNs that define the authorised collection scope.

.PARAMETER OutputPath
    Path of the JSON collection document to write.

.PARAMETER Credential
    Optional PSCredential for the dedicated read-only collection account.

.PARAMETER AuthorizationReference
    Mandatory reference (ticket / engagement id) proving the customer authorised this collection.
    It is stored in scope.description of the output.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Server,
    [Parameter(Mandatory)] [string[]] $SearchBase,
    [Parameter(Mandatory)] [string] $OutputPath,
    [Parameter(Mandatory)] [string] $AuthorizationReference,
    [System.Management.Automation.PSCredential] $Credential
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$CollectorName    = 'identityops-windows-collector'
$CollectorVersion = '0.0.0-stub'
$ContractVersion  = '1.0'

# --- Attribute allow-list (LDAP attribute -> contract field) ----------------------------------
$UserAttributes = [ordered]@{
    'objectGUID'          = 'object_guid'
    'objectSid'           = 'object_sid'
    'distinguishedName'   = 'distinguished_name'
    'sAMAccountName'      = 'sam_account_name'
    'userPrincipalName'   = 'user_principal_name'
    'displayName'         = 'display_name'
    'department'          = 'department'
    'title'               = 'title'
    'manager'             = 'manager'
    'description'         = 'description'
    'userAccountControl'  = 'enabled'            # ACCOUNTDISABLE flag (0x2) -> enabled = $false
    'adminCount'          = 'admin_count'
    'whenCreated'         = 'when_created'
    'lastLogonTimestamp'  = 'last_logon'         # absent -> null (= never logged on)
    'pwdLastSet'          = 'password_last_set'  # 0 -> "never" (must change at next logon)
    'accountExpires'      = 'account_expires'    # 0 or 0x7FFFFFFFFFFFFFFF -> "never"
    # 'owner' has no standard attribute; map from an agreed extensionAttribute / CMDB if available.
}
$GroupAttributes    = @('objectGUID', 'objectSid', 'distinguishedName', 'sAMAccountName', 'name', 'description',
                        'groupType', 'member')  # 'member' needs ranged retrieval for large groups
$ComputerAttributes = @('objectGUID', 'objectSid', 'distinguishedName', 'name', 'dNSHostName',
                        'operatingSystem', 'operatingSystemVersion', 'userAccountControl', 'lastLogonTimestamp')

function Get-IOUsers      { throw 'NOT IMPLEMENTED: real LDAP collection has not been implemented or validated.' }
function Get-IOGroups     { throw 'NOT IMPLEMENTED: real LDAP collection has not been implemented or validated.' }
function Get-IOComputers  { throw 'NOT IMPLEMENTED: real LDAP collection has not been implemented or validated.' }
function Get-IOOUs        { throw 'NOT IMPLEMENTED: real LDAP collection has not been implemented or validated.' }

function ConvertFrom-FileTime([Int64] $Value) {
    # Reference conversion for the future implementation.
    if ($Value -eq 0 -or $Value -eq [Int64]::MaxValue) { return 'never' }
    return [DateTime]::FromFileTimeUtc($Value).ToString('o')
}

Write-Warning 'IdentityOps collector STUB: no directory connection will be made and no data will be produced.'
throw 'The IdentityOps Windows collector is a stub. Use demo mode, or implement and validate the collector first.'
