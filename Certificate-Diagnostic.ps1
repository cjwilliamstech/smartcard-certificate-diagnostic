#Requires -Version 5.1
<#
.SYNOPSIS
  Read-only smart card certificate inventory and revocation diagnostic.
.DESCRIPTION
  Inspects the current Windows user's Personal certificate store, checks
  certificate-chain revocation, and compares certificates to inserted cards.
  Does not delete certificates or keys. No organization-specific settings.
.EXAMPLE
  .\Certificate-Diagnostic.ps1
.EXAMPLE
  .\Certificate-Diagnostic.ps1 -IssuerContains 'Issuing CA' -SkipSmartCard
#>
[CmdletBinding()]
param(
    [string]$IssuerContains = '',
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE 'Documents\CertificateDiagnosticReports'),
    [switch]$SkipSmartCard,
    [switch]$NoBrowser
)
$ErrorActionPreference = 'Stop'
function HtmlEncode([string]$Value) { [System.Net.WebUtility]::HtmlEncode($Value) }
$Identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$Computer = $env:COMPUTERNAME
$TimeStamp = Get-Date -Format 'yyyyMMdd_HHmmss'
New-Item -Path $OutputDirectory -ItemType Directory -Force | Out-Null
$Base = Join-Path $OutputDirectory "CertificateDiagnostic_$TimeStamp"
$CardHashes = @()
$Discovery = 'Not attempted'
$CardDiscoveryComplete = $false
if (-not $SkipSmartCard) {
    try {
        $Raw = @(& certutil.exe -scinfo 2>&1 | ForEach-Object { $_.ToString() })
        $Code = $LASTEXITCODE
        $Text = $Raw -join "`n"
        foreach ($Match in [regex]::Matches($Text,'(?im)^\s*Cert Hash\(sha1\):\s*([a-f0-9]{40})\s*$')) {
            $Hash = $Match.Groups[1].Value.ToUpperInvariant()
            if ($CardHashes -notcontains $Hash) { $CardHashes += $Hash }
        }
        if ($Code -eq 0 -and $CardHashes.Count -gt 0) {
            $CardDiscoveryComplete = $true
            $Discovery = 'Completed for inserted/redirected card(s)'
        } else { $Discovery = "Incomplete (exit code: $Code; certificates: $($CardHashes.Count))" }
    } catch { $Discovery = "Failed: $($_.Exception.Message)" }
} else { $Discovery = 'Skipped by operator' }
$Certs = @(Get-ChildItem -Path Cert:\CurrentUser\My)
if (-not [string]::IsNullOrWhiteSpace($IssuerContains)) {
    $Certs = @($Certs | Where-Object { $_.Issuer.IndexOf($IssuerContains,[StringComparison]::OrdinalIgnoreCase) -ge 0 })
}
$Results = @()
foreach ($Cert in $Certs) {
    $Thumb = $Cert.Thumbprint.ToUpperInvariant()
    $OnCard = ($CardDiscoveryComplete -and $CardHashes -contains $Thumb)
    $Valid = $false; $LeafRevoked = $false; $ChainStatus = 'Not checked'; $ErrorMessage = ''
    $Chain = $null
    try {
        $Chain = New-Object Security.Cryptography.X509Certificates.X509Chain
        $Chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::Online
        $Chain.ChainPolicy.RevocationFlag = [Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
        $Chain.ChainPolicy.VerificationFlags = [Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
        $Chain.ChainPolicy.UrlRetrievalTimeout = New-TimeSpan -Seconds 15
        $Valid = $Chain.Build($Cert)
        $Flags = @($Chain.ChainStatus | ForEach-Object { $_.Status.ToString() })
        $ChainStatus = if ($Flags.Count -eq 0) { 'No chain errors' } else { $Flags -join '; ' }
        if ($Chain.ChainElements.Count -gt 0) {
            foreach ($Entry in $Chain.ChainElements[0].ChainElementStatus) {
                if (($Entry.Status -band [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::Revoked) -ne 0) {
                    $LeafRevoked = $true
                }
            }
        }
    } catch { $ErrorMessage = $_.Exception.Message; $ChainStatus = 'Validation error' }
    finally { if ($null -ne $Chain) { $Chain.Reset() } }
    if ($LeafRevoked) { $Revocation = 'Revoked' }
    elseif ($Valid) { $Revocation = 'Chain Valid' }
    elseif ($ChainStatus -match 'RevocationStatusUnknown|OfflineRevocation') { $Revocation = 'Revocation Unknown' }
    else { $Revocation = 'Validation Failed / Unknown' }
    if (-not $CardDiscoveryComplete) {
        $Action = 'REVIEW'; $Reason = 'Card discovery incomplete or skipped; no removal recommendation.'
    } elseif ($OnCard -and $LeafRevoked) {
        $Action = 'REVIEW'; $Reason = 'Revoked certificate is on inserted card; investigate.'
    } elseif ($OnCard) {
        $Action = 'KEEP'; $Reason = 'Certificate matches inserted card.'
    } elseif ($LeafRevoked) {
        $Action = 'REMOVE CANDIDATE'; $Reason = 'Revoked leaf; not on inserted card. Confirm other cards and uses before deletion.'
    } elseif ($Valid) {
        $Action = 'NO ACTION'; $Reason = 'Chain valid; may belong to another card or application.'
    } else {
        $Action = 'REVIEW'; $Reason = 'Revocation or chain status is inconclusive.'
    }
    $Results += [pscustomobject]@{
        Computer = $Computer; WindowsUser = $Identity; Subject = $Cert.Subject
        Issuer = $Cert.Issuer; SerialNumber = $Cert.SerialNumber; Thumbprint = $Thumb
        ValidFrom = $Cert.NotBefore; Expires = $Cert.NotAfter
        OnInsertedCard = $OnCard; ChainValid = $Valid; Revocation = $Revocation
        ChainStatus = $ChainStatus; ValidationError = $ErrorMessage
        Recommendation = $Action; Reason = $Reason
    }
}
$Results | Sort-Object Subject,Expires | Format-Table Subject,Expires,Revocation,Recommendation -AutoSize
$Results | Export-Csv -Path "$Base.csv" -NoTypeInformation -Encoding UTF8
$Results | Format-List * | Out-File -FilePath "$Base.txt" -Encoding UTF8
$Rows = foreach ($Item in $Results) {
    $Class = switch ($Item.Recommendation) {
        'KEEP' {'keep'} 'REMOVE CANDIDATE' {'remove'} default {'review'}
    }
    '<tr class="{0}"><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td></tr>' -f `
        $Class,(HtmlEncode $Item.Subject),(HtmlEncode $Item.Issuer), `
        (HtmlEncode $Item.Thumbprint),(HtmlEncode ($Item.Expires.ToString('yyyy-MM-dd HH:mm'))), `
        (HtmlEncode $Item.Revocation),(HtmlEncode $Item.Recommendation)
}
$SafeUser = HtmlEncode $Identity
$SafeComputer = HtmlEncode $Computer
$SafeDiscovery = HtmlEncode $Discovery
$SafeFilter = HtmlEncode $IssuerContains
$Count = $Results.Count
$RemoveCount = @($Results | Where-Object { $_.Recommendation -eq 'REMOVE CANDIDATE' }).Count
$Html = @"
<!doctype html><html><head><meta charset="utf-8"><title>Certificate Diagnostic</title>
<style>body{font-family:Segoe UI,Arial;margin:28px;background:#f5f7fb;color:#222}h1{color:#164a7b}
.panel{background:#fff;padding:18px;margin-bottom:18px;border-radius:8px}
table{border-collapse:collapse;width:100%;background:white;font-size:13px}
th{background:#164a7b;color:white;text-align:left;padding:10px}td{border:1px solid #ddd;padding:9px;overflow-wrap:anywhere}
.keep{background:#e7f5e9}.remove{background:#fce7e7}.review{background:#fff3d6}</style></head><body>
<h1>Certificate Diagnostic Report</h1><div class="panel"><p><b>Computer:</b> $SafeComputer</p>
<p><b>Windows user:</b> $SafeUser</p><p><b>Issuer filter:</b> $SafeFilter</p>
<p><b>Card discovery:</b> $SafeDiscovery</p><p><b>Certificates:</b> $Count</p>
<p><b>Removal candidates:</b> $RemoveCount</p><p><b>Generated:</b> $(Get-Date)</p></div>
<table><thead><tr><th>Subject</th><th>Issuer</th><th>Thumbprint</th><th>Expires</th><th>Revocation</th><th>Recommendation</th></tr></thead>
<tbody>$($Rows -join "`n")</tbody></table>
<p><b>READ ONLY:</b> No certificates were deleted. Candidate status is not deletion authorization.
Revocation checks may use cached CRLs. Check other cards and certificate uses before removal.</p>
</body></html>
"@
$Html | Out-File -FilePath "$Base.html" -Encoding UTF8
Write-Host "Discovery: $Discovery" -ForegroundColor Cyan
Write-Host "HTML: $Base.html" -ForegroundColor Green
Write-Host "CSV: $Base.csv"
Write-Host "TXT: $Base.txt"
Write-Host 'Read-only run complete; no certificates or keys changed.' -ForegroundColor Green
if (-not $NoBrowser) { Start-Process "$Base.html" }
