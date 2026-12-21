# Smart Card Certificate Diagnostic

A **read-only**, Windows PowerShell 5.1 tool to investigate duplicate, expired, or revoked certificates in the current Windows user’s Personal certificate store. Useful when a browser offers multiple certificates during client-certificate or smart-card authentication.

## What it does
- Inventories `Cert:\CurrentUser\My` (optionally filtered by issuing CA text).
- Uses `certutil -scinfo` to discover certificates on inserted/redirected smart cards.
- Compares SHA-1 certificate thumbprints and checks X.509 chain/revocation status.
- Classifies results as `KEEP`, `REMOVE CANDIDATE`, `REVIEW`, or `NO ACTION`.
- Exports HTML, CSV and TXT to the current user's Documents folder.
- **Never deletes certificates, keys, or smart card containers.**

## Requirements
- Windows PowerShell 5.1, Windows smart card support, and accessible CRL/OCSP infrastructure.
- Run **as the affected Windows user**, not through Run as different user.
- Insert the current smart card. If multiple cards are active, inspect each before considering removal.

## Quick start
```powershell
# Inventory all certificates in the current user's Personal store
.\Certificate-Diagnostic.ps1

# Limit inventory to an issuer substring (replace with your own CA name)
.\Certificate-Diagnostic.ps1 -IssuerContains 'Issuing CA'

# Store reports elsewhere and do not open browser
.\Certificate-Diagnostic.ps1 -OutputDirectory 'C:\Temp\CertReports' -NoBrowser

# Inventory without card enumeration; all entries are REVIEW
.\Certificate-Diagnostic.ps1 -SkipSmartCard
```

## Recommendations
| Result | Meaning |
| --- | --- |
| KEEP | Thumbprint matches a certificate on an inserted card. |
| REMOVE CANDIDATE | Leaf certificate is revoked and not on an inserted card. Requires human approval. |
| REVIEW | Card discovery failed/skipped, or revocation/chain results need investigation. |
| NO ACTION | Chain validated but certificate is not on the inserted card. |

## Safe manual cleanup
1. Run the diagnostic under the affected Windows account on the affected computer.
2. Review the HTML report and independently confirm revocation, other active cards, and certificate use.
3. Press the Windows key, type `certmgr.msc`, and open **Current User > Personal > Certificates**.
4. Match the **full thumbprint** of each explicitly approved removal candidate.
5. Delete only the approved certificate *store entry*. **Do not delete smart card key containers or private keys.**
6. Restart the browser, retest authentication, rerun the diagnostic, and retain before/after reports in an approved location.

## Limitations
- Current-user scope is per profile, per machine. It does not query a CA database or all issued certificates.
- `certutil -scinfo` text output is Windows-version/middleware/language dependent; validate it in your environment.
- Only inserted or redirected cards can be compared. A certificate absent from the current card may belong to another active card.
- Online revocation mode may use cached CRLs; unknown/offline status is not proof of revocation.
- The tool has not been executed against your environment; pilot it before broad use.
- Reports include identity/certificate metadata; protect them appropriately and do not commit reports to Git.

## Publishing
Review your employer's intellectual property, security, and open-source publication policies before publishing code derived from workplace work. No organization-specific names, CA details, endpoints, user identifiers, or certificate thumbprints are included in this repository.

## License
No license has been selected. Add an appropriate open-source license after confirming you have rights to publish the code.
