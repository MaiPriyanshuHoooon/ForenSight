# One-time: mint a self-signed code-signing cert and trust it, so a test-signed .sys will load.
# Run elevated on the VM. Idempotent -- re-running finds the existing cert and re-checks the stores.
$ErrorActionPreference = 'Stop'
$subject = 'CN=ForenSight Test Signing'

$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $subject } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Subject $subject -Type CodeSigningCert `
        -CertStoreLocation Cert:\LocalMachine\My -KeyUsage DigitalSignature `
        -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(5)
    Write-Output "created $($cert.Thumbprint)"
} else {
    Write-Output "reusing $($cert.Thumbprint)"
}

# Root makes the chain verify; TrustedPublisher stops the load-time trust prompt/refusal.
foreach ($storeName in 'Root', 'TrustedPublisher') {
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, 'LocalMachine')
    $store.Open('ReadWrite')
    if (-not ($store.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })) {
        $store.Add($cert)
        Write-Output "added to $storeName"
    } else {
        Write-Output "already in $storeName"
    }
    $store.Close()
}
