# ── Configuration ──────────────────────────────────────────────────────────────
$vaultName = (Read-Host "Enter vault name").Trim()
if ([string]::IsNullOrEmpty($vaultName)) {
    Write-Host "No vault name provided. Exiting." -ForegroundColor Red
    return
}

# ── Find the cert ───────────────────────────────────────────────────────────────
$store = [System.Security.Cryptography.X509Certificates.X509Store]::new(
    "My", [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
$store.Open("ReadOnly")

$cert = $store.Certificates |
    Where-Object { $_.Subject -imatch "CN=Vault:\s*$vaultName" } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1

$store.Close()

if (-not $cert) { Write-Error "No Vault certificate found for '$vaultName'"; return }

# ── Basic identity fields ────────────────────────────────────────────────────────
Write-Host "`n=== CERTIFICATE IDENTITY ===" -ForegroundColor Cyan
[PSCustomObject]@{
    Subject       = $cert.Subject
    Thumbprint    = $cert.Thumbprint
    SerialNumber  = $cert.SerialNumber
    NotBefore     = $cert.NotBefore
    NotAfter      = $cert.NotAfter
    RsaKeySize    = $cert.PublicKey.Key.KeySize
    HasPrivateKey = $cert.HasPrivateKey
    FriendlyName  = $cert.FriendlyName
} | Format-List

# ── Extensions ──────────────────────────────────────────────────────────────────
Write-Host "=== EXTENSIONS ===" -ForegroundColor Cyan

foreach ($ext in $cert.Extensions) {
    $oid      = $ext.Oid.Value
    $friendly = switch ($oid) {
        "2.5.29.15" { "Key Usage"                        }
        "2.5.29.37" { "Enhanced Key Usage"               }
        "2.5.29.17" { "Subject Alternative Name"         }
        "2.5.29.19" { "Basic Constraints"                }
        "1.3.6.1.4.1.99999.1.1" { "Vault EKU OID"       }
        "1.3.6.1.4.1.99999.1.2" { "Certificate Binding Identifier" }
        default     { if ($ext.Oid.FriendlyName) { $ext.Oid.FriendlyName } else { "(unknown)" } }
    }

    Write-Host "`n  [$oid]  $friendly  (critical=$($ext.Critical))" -ForegroundColor Yellow

    switch ($oid) {
        "2.5.29.15" {   # Key Usage
            $ku = [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]$ext
            Write-Host "    KeyUsages: $($ku.KeyUsages)"
        }
        "2.5.29.37" {   # Enhanced Key Usage
            $eku = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$ext
            foreach ($o in $eku.EnhancedKeyUsages) {
                $fn = if ($o.FriendlyName) { $o.FriendlyName } else { '(none registered)' }
                Write-Host "    OID: $($o.Value)  FriendlyName: $fn"
            }
        }
        "2.5.29.17" {   # SAN
            $san = $ext.Format($true)   # multi-line human-readable
            Write-Host "    $($san.Trim() -replace '\r?\n', "`n    ")"
        }
        "2.5.29.19" {   # Basic Constraints
            $bc = [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$ext
            Write-Host "    CertificateAuthority : $($bc.CertificateAuthority)"
            Write-Host "    HasPathLength        : $($bc.HasPathLengthConstraint)"
        }
        "1.3.6.1.4.1.99999.1.2" {  # Binding ID — decode raw bytes → GUID
            # AsnEncodedData wraps the value in an OCTET STRING tag (04 10 <16 bytes>)
            # Strip the tag+length prefix to get the raw 16 bytes
            $raw = $ext.RawData
            if ($raw.Length -eq 18 -and $raw[0] -eq 0x04 -and $raw[1] -eq 0x10) {
                $guidBytes = $raw[2..17]
            } else {
                $guidBytes = $raw   # fallback if no wrapping
            }
            $guid = [System.Guid]::new([byte[]]$guidBytes)
            Write-Host "    BindingId (GUID): $guid"
            Write-Host "    Raw hex         : $([BitConverter]::ToString($guidBytes))"
        }
        default {
            Write-Host "    RawData (hex): $([BitConverter]::ToString($ext.RawData))"
        }
    }
}

Write-Host "`n=== EXPECTED VALUES ===" -ForegroundColor Cyan
Write-Host "  Key Usage                    : KeyEncipherment, DataEncipherment  (critical=True)"
Write-Host "  Enhanced Key Usage OID       : 1.3.6.1.4.1.99999.1.1             (critical=False)"
Write-Host "  Certificate Binding ID OID   : 1.3.6.1.4.1.99999.1.2             (critical=False)"
Write-Host "  Subject Alternative Name     : DNS=$($vaultName.ToLower()).vault.internal (critical=False)"
Write-Host "  Basic Constraints            : CA=false                           (critical=True)"
Write-Host "  Extension count              : 5"
Write-Host ""
Write-Host "  Actual extension count       : $($cert.Extensions.Count)" -ForegroundColor $(if ($cert.Extensions.Count -eq 5) {"Green"} else {"Red"})