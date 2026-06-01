# RannLab PDF Signing Tool
### Task 1 — Self-Signed Certificate Generation + PDF Digital Signing
**.NET 10 | iText 9.6.0 | BouncyCastle | Serilog**

---

## 1. Project Overview

RannLab PDF Signing Tool is a .NET 10 console application that demonstrates enterprise-grade PDF digital signing and verification. It implements the full eSign workflow:

- Generates a self-signed RSA X.509 certificate (PFX + CER)
- Signs a PDF document using CMS detached signature (PAdES-like)
- Verifies the signed PDF and produces a detailed audit report
- Outputs structured JSON + human-readable verification results
- Enforces single-signing policy with clear error on re-sign attempts

| Component | Technology | Version |
|---|---|---|
| Runtime | .NET | 10.0 |
| PDF Library | iText7 | 9.6.0 |
| Cryptography | Bouncy Castle Adapter | 9.6.0 |
| Logging | Serilog + File Sink | 4.3.1 / 7.0.0 |
| Configuration | Microsoft.Extensions.Configuration.Json | 10.0.8 |
| Test Framework | xUnit | Latest |

---

## 2. Prerequisites

- .NET 10 SDK — https://dotnet.microsoft.com/download
- Any PDF viewer (Adobe Acrobat Reader recommended for signature validation)
- PowerShell or Command Prompt

Verify .NET installation:

```bash
dotnet --version
```

---

## 3. Project Structure

```
RannLab.PDFSigningTool/
  Services/
    CertificateService.cs            <- RSA cert generation
    PdfSigningService.cs             <- PDF signing with iText
    PdfVerificationService.cs        <- Signature verification + report
  Models/
    PdfSettings.cs                   <- Config model
  SampleFiles/
    Input/input.pdf                  <- Unsigned input PDF
    Output/signed_output.pdf         <- Signed output PDF
    Output/verification_report.json  <- JSON verification report
  Certificates/
    testsigner.pfx                   <- Generated PFX (password protected)
    testsigner.cer                   <- Exported public certificate
  Logs/
    log-YYYYMMDD.txt                 <- Daily rolling Serilog logs
  Program.cs                         <- Entry point
  appsettings.json                   <- Configuration
RannLab.PDFSigningTool.Tests/
  CertificateServiceTests.cs         <- 6 unit tests for cert generation
  PdfVerificationServiceTests.cs     <- 10 unit tests for signing + verification
```

---

## 4. Configuration

All paths and settings are configured in `appsettings.json`:

```json
{
  "Paths": {
    "InputPdf":  "SampleFiles/Input/input.pdf",
    "OutputPdf": "SampleFiles/Output/signed_output.pdf",
    "PfxPath":   "Certificates/testsigner.pfx",
    "CerPath":   "Certificates/testsigner.cer"
  },
  "Certificate": {
    "Password": "pass@123"
  },
  "PdfSignature": {
    "Reason":   "Testing",
    "Location": "Greater Noida",
    "Contact":  "security@rannlab.com"
  }
}
```

> ⚠️ Never commit real passwords to source control. Use environment variables or a secrets manager in production.

---

## 5. How to Run

### Build

```bash
cd E:\Assignment\RannLab.PDFSigningTool
dotnet build
```

### Run

```bash
dotnet run
```

### Expected Output

```
Input PDF  : ...\SampleFiles\Input\input.pdf
Output PDF : ...\SampleFiles\Output\signed_output.pdf
Subject    : CN=RannLab Test Signer, O=RannLab, C=IN
Thumbprint : <SHA256 hex>
Expiry     : 6/1/2027 ...
PDF signed successfully!

── Testing second signing attempt ────────────────────
✔ Second signing blocked as expected:
  PDF already contains 1 signature(s). Re-signing is not permitted.
  Existing signatures: Signature1.
  To add another signature, use a new unsigned PDF.

── Verifying signed PDF ──────────────────────────────
╔══════════════════════════════════════════════════════╗
║          PDF SIGNATURE VERIFICATION REPORT           ║
╚══════════════════════════════════════════════════════╝
  ✔ Crypto Integrity     : YES   <- Hash matches (mathematically valid)
  ✔ Covers Whole Doc     : YES   <- No content added after signing
  ✔ Time Within Validity : YES   <- Signed while cert was active
  ✔ Trusted Root         : NO    <- Self-signed cert (expected NO)

JSON report saved to: ...\SampleFiles\Output\verification_report.json
```

### Run Unit Tests

```bash
cd E:\Assignment\RannLab.PDFSigningTool.Tests
dotnet test
```

Expected result:

```
Test summary: total: 16, failed: 0, succeeded: 16, skipped: 0
```

---

## 6. Why iText 9.6.0 — Library Choice Justification

### Comparison with Alternatives

| Criterion | iText 9.6.0 | PdfSharp | iTextSharp (old) |
|---|---|---|---|
| PDF Signing (CMS/PAdES) | Full support | Not supported | Partial |
| Bouncy Castle Integration | Native | None | Manual |
| .NET 10 Support | Yes | Limited | No |
| Signature Verification API | Built-in | None | Partial |
| Active Maintenance | Yes | Community only | Abandoned |
| License | AGPL v3 / Commercial | MIT | LGPL (old) |

### License Implications

- **AGPL v3 (free)** — suitable for open-source projects where source code is also open
- **Commercial license** — required if distributing a closed-source application using iText
- For this assignment (internal/test use), AGPL v3 applies

> ⚠️ If deploying as a commercial product, a paid iText license is required. See https://itextpdf.com/pricing

---

## 7. How Incremental PDF Updates Affect Signature Integrity

### What Are Incremental Updates?

PDF supports appending new content to an existing file without modifying the original bytes. This is called an incremental update. It is used for:

- Adding annotations or comments after signing
- Appending a second digital signature
- Updating form field values

### Why This Is a Security Concern

- The original signature remains mathematically valid for its byte range
- But new appended content is **NOT** covered by the original signature
- A PDF reader may show the signature as valid even though new unsigned content exists
- This is known as an **Incremental Saving Attack (ISA)** — a documented PDF vulnerability

### How This Tool Handles It

Re-signing is explicitly blocked with a clear error:

```
PDF already contains 1 signature(s). Re-signing is not permitted.
Existing signatures: Signature1.
To add another signature, use a new unsigned PDF.
```

The verification report also checks `CoversWholeDocument`:

- **YES** — signature covers the entire PDF byte range (safe)
- **NO** — content was added after signing (security risk)

> **Design Decision:** We chose to FAIL on re-sign rather than append, because appending
> creates ambiguity about what content is actually signed. For audit-grade workflows,
> each signed PDF should be a clean, single-signature document.

---

## 8. Trust Chain vs Signature Validity — Critical eSign Concept

### Crypto Validity (Signature Integrity)

**Answers: Was this PDF modified after signing?**

- The signing process computes a SHA-256 hash of the entire PDF byte range
- This hash is encrypted with the signer's RSA private key
- Verification decrypts the hash using the public key and compares
- If hashes match = document is intact and was not tampered with
- This works even for self-signed certificates

✔ **Crypto Valid = YES means the PDF has NOT been modified since signing.**

### Trust Validity (Certificate Trust)

**Answers: Can we trust WHO signed this document?**

- A certificate is trusted only if it chains to a known Certificate Authority (CA)
- Known CAs are pre-installed in OS/browser trust stores (DigiCert, GlobalSign, etc.)
- Self-signed certificates have no CA — they vouch for themselves
- Adobe Reader shows "Signature validity is unknown" for self-signed certs
- This does NOT mean the signature is invalid — it means the signer is unverified by a CA

### Summary Table

| Check | What It Means | Self-Signed Result | CA-Signed Result |
|---|---|---|---|
| Crypto Integrity | PDF not modified after signing | YES (passes) | YES (passes) |
| Covers Whole Doc | Entire PDF is signed | YES (passes) | YES (passes) |
| Time Within Validity | Signed during cert lifetime | YES (passes) | YES (passes) |
| Trusted Root | Cert issued by known CA | NO (expected) | YES (passes) |

> ⚠️ **Trusted Root = NO is EXPECTED for self-signed certificates.**
> It does NOT indicate tampering. It indicates the signer identity is not verified by a CA.
> In production, use a certificate from a trusted CA for full validation.

---

## 9. Edge Cases Handled

| Edge Case | How Handled |
|---|---|
| Encrypted / password-protected PDF | PdfReader throws exception — caught and logged with clear message |
| Missing input PDF | FileNotFoundException thrown before any processing begins |
| Missing PFX file | FileNotFoundException with descriptive message |
| Wrong PFX password | CryptographicException thrown by X509CertificateLoader |
| PDF already signed (re-sign attempt) | InvalidOperationException with clear message listing existing signatures |
| Output file locked by another process | IOException — close PDF viewer and retry |
| Missing signature field in PDF | SignatureUtil returns empty list — report shows 0 signatures |
| Null or empty input parameters | ArgumentException.ThrowIfNullOrWhiteSpace catches all nulls early |
| Output directory missing | Directory.CreateDirectory ensures it is created before signing |

---

## 10. Deliverables

| Deliverable | Location | Status |
|---|---|---|
| Source code | RannLab.PDFSigningTool/ | Done |
| Unsigned sample PDF | SampleFiles/Input/input.pdf | Done |
| Signed sample PDF | SampleFiles/Output/signed_output.pdf | Done |
| Verification report (JSON) | SampleFiles/Output/verification_report.json | Done |
| Unit tests (16 tests passing) | RannLab.PDFSigningTool.Tests/ | Done |
| Serilog logs | Logs/log-YYYYMMDD.txt | Done |
| README | README.md | Done |

---

## 11. Security Notes

### Secure Storage Guidance

- Never store PFX passwords in plain text in source code or config files
- Use environment variables: `Environment.GetEnvironmentVariable("PFX_PASSWORD")`
- In production use Azure Key Vault, AWS Secrets Manager, or HashiCorp Vault
- The `Certificates/` folder must be excluded from source control
- Logs must never contain passwords, private keys, or PII data

### Recommended .gitignore Entries

```
Certificates/
Logs/
SampleFiles/Output/
appsettings.*.json
```

---

*RannLab Technologies Pvt. Ltd. | Task 1 — PDF Digital Signing Tool | 2026*
