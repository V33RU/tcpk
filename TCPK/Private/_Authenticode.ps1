# What went wrong with a signature that PowerShell reports as UnknownError. PowerShell folds
# every WinVerifyTrust error it has no name for into that one status. Some are faults in the
# signature (self-signed or untrusted root, revoked or expired signer), some are faults of the
# scan host (no revocation answer). The on-disk and the loaded-module checks both read it here,
# so the same file gets the same answer from either.

# WinVerifyTrust could not get a revocation answer: CRYPT_E_NO_REVOCATION_CHECK,
# CRYPT_E_REVOCATION_OFFLINE, CERT_E_REVOCATION_FAILURE. A gap in the scan, not a fault.
$script:TcpkSigRevocationUnknownCodes = @('0x80092012', '0x80092013', '0x800B010E')
# CERT_E_REVOKED and CRYPT_E_REVOKED: the CA says the signer must not be trusted.
$script:TcpkSigRevokedCodes = @('0x800B010C', '0x80092010')

# The WinVerifyTrust error code behind a Signature, as '0x800B0109', or '' when it cannot be
# read. PowerShell keeps it only in a private UInt32 field (_win32Error in 7.x). StatusMessage
# is localized, so it cannot be matched. The field is found by type, not name, so a rename
# between PowerShell versions does not break it.
function Get-TcpkAuthenticodeErrorCode {
    [CmdletBinding()]
    param([AllowNull()][object]$Signature)
    if ($null -eq $Signature) { return '' }
    try {
        $fields = @($Signature.GetType().GetFields([Reflection.BindingFlags]'NonPublic,Instance') |
            Where-Object { $_.FieldType -eq [uint32] })
        if ($fields.Count -eq 1) { return ('0x{0:X8}' -f $fields[0].GetValue($Signature)) }
    } catch { }
    ''
}

# Kind is one of:
#   no-signer             no signer certificate: not a PE, or verification failed before one was read
#   expired-no-timestamp  signer expired and no timestamp keeps the signature valid
#   revocation-unknown    the scan host got no revocation answer
#   revoked               the CA revoked the signer
#   self-signed           nothing explains the rejection but the signer itself
#   untrusted-chain       CA-issued signer whose chain did not build or ends in an untrusted
#                         root; an offline host fails a correctly signed file the same way
function Get-TcpkSignatureFault {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Signature)
    $code = Get-TcpkAuthenticodeErrorCode -Signature $Signature
    $cert = $Signature.SignerCertificate
    $kind = 'untrusted-chain'
    if (-not $cert) {
        $kind = 'no-signer'
    } elseif ($cert.NotAfter -lt (Get-Date) -and -not $Signature.TimeStamperCertificate) {
        $kind = 'expired-no-timestamp'
    } elseif ($code -in $script:TcpkSigRevocationUnknownCodes) {
        $kind = 'revocation-unknown'
    } elseif ($code -in $script:TcpkSigRevokedCodes) {
        $kind = 'revoked'
    } elseif ("$($cert.Subject)" -eq "$($cert.Issuer)") {
        $kind = 'self-signed'
    }
    [pscustomobject]@{ Kind = $kind; Code = $code }
}

# A code-signing certificate valid for only a few days. Cloud code-signing services issue such
# ephemeral certificates and rely on a trusted RFC3161 timestamp to keep the signature valid after
# the certificate expires (legitimate), but the short window also weakens revocation-based trust
# and is the pattern campaigns abuse by rotating fresh short certs to stay ahead of revocation. The
# validity window is a certificate fact; this only classifies it. Returns $false when either date
# is missing or the window is not positive.
function Test-TcpkCertEphemeral {
    [CmdletBinding()]
    param([AllowNull()][object]$NotBefore, [AllowNull()][object]$NotAfter, [int]$MaxDays = 10)
    if ($null -eq $NotBefore -or $null -eq $NotAfter) { return $false }
    $d = $null
    try { $d = ([datetime]$NotAfter - [datetime]$NotBefore).TotalDays } catch { return $false }
    return ($d -gt 0 -and $d -le $MaxDays)
}
