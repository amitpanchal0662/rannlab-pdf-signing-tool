using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

using iText.Bouncycastle.X509;
using iText.Commons.Bouncycastle.Cert;
using iText.Kernel.Pdf;
using iText.Signatures;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;

namespace RannLab.PDFSigningTool.Services;

public record SignatureVerificationResult
{
    public string FieldName { get; init; } = "";
    public string DigestAlgorithm { get; init; } = "";
    public string SignerSubject { get; init; } = "";
    public string SignerThumbprint { get; init; } = "";
    public bool IsIntact { get; init; }
    public bool IsTrusted { get; init; }
    public bool IsSigningTimeWithinValidity { get; init; }
    public bool CoversWholeDocument { get; init; }
    public DateTime? SigningTime { get; init; }
    public DateTime CertValidFrom { get; init; }
    public DateTime CertValidTo { get; init; }
}

public record VerificationReport
{
    public string PdfPath { get; init; } = "";
    public int SignatureCount { get; init; }
    public List<SignatureVerificationResult> Signatures { get; init; } = [];
    public DateTime VerifiedAt { get; init; }
}

public class PdfVerificationService
{
    public VerificationReport Verify(string signedPdf, string cerPath)
    {
        // ── Validate inputs ────────────────────────────────────────────────
        ArgumentException.ThrowIfNullOrWhiteSpace(signedPdf, nameof(signedPdf));
        ArgumentException.ThrowIfNullOrWhiteSpace(cerPath, nameof(cerPath));

        if (!File.Exists(signedPdf))
            throw new FileNotFoundException("Signed PDF not found.", signedPdf);

        if (!File.Exists(cerPath))
            throw new FileNotFoundException("CER file not found.", cerPath);

        // ── Load trusted certificate from .cer ─────────────────────────────
        var trustedCert = LoadTrustedCert(cerPath);

        // ── Open PDF and collect signature info ────────────────────────────
        using var reader = new PdfReader(signedPdf);
        using var pdfDoc = new PdfDocument(reader);

        var sigUtil = new SignatureUtil(pdfDoc);
        var sigNames = sigUtil.GetSignatureNames();
        var results = new List<SignatureVerificationResult>();

        foreach (var name in sigNames)
        {
            var pkcs7 = sigUtil.ReadSignatureData(name);

            // ── Crypto integrity check ─────────────────────────────────────
            bool isIntact = pkcs7.VerifySignatureIntegrityAndAuthenticity();

            // ── Covers whole document check ────────────────────────────────
            bool coversWhole = sigUtil.SignatureCoversWholeDocument(name);

            // ── Extract signer certificate ─────────────────────────────────
            var signerCert = pkcs7.GetSigningCertificate();
            var bcCert = ((X509CertificateBC)signerCert).GetCertificate();
            var subject = bcCert.SubjectDN.ToString() ?? "";
            var thumbprint = GetThumbprint(signerCert);
            var certValidFrom = bcCert.NotBefore;
            var certValidTo = bcCert.NotAfter;

            // ── Signing time ───────────────────────────────────────────────
            DateTime? signingTime = pkcs7.GetSignDate() == DateTime.MinValue
                ? null
                : pkcs7.GetSignDate();

            // ── Signing time within cert validity ──────────────────────────
            bool timeValid = signingTime.HasValue
                && signingTime.Value >= certValidFrom
                && signingTime.Value <= certValidTo;

            // ── Trust check: does signer cert match our trusted .cer ───────
            bool isTrusted = CheckTrust(signerCert, trustedCert);

            // ── Digest algorithm ───────────────────────────────────────────
            string digestAlgo = pkcs7.GetDigestAlgorithmName();

            results.Add(new SignatureVerificationResult
            {
                FieldName = name,
                DigestAlgorithm = digestAlgo,
                SignerSubject = subject,
                SignerThumbprint = thumbprint,
                IsIntact = isIntact,
                IsTrusted = isTrusted,
                IsSigningTimeWithinValidity = timeValid,
                CoversWholeDocument = coversWhole,
                SigningTime = signingTime,
                CertValidFrom = certValidFrom,
                CertValidTo = certValidTo,
            });
        }

        return new VerificationReport
        {
            PdfPath = signedPdf,
            SignatureCount = sigNames.Count,
            Signatures = results,
            VerifiedAt = DateTime.UtcNow,
        };
    }

    public void PrintReport(VerificationReport report)
    {
        var sb = new StringBuilder();

        sb.AppendLine("╔══════════════════════════════════════════════════════╗");
        sb.AppendLine("║          PDF SIGNATURE VERIFICATION REPORT           ║");
        sb.AppendLine("╚══════════════════════════════════════════════════════╝");
        sb.AppendLine($"  PDF        : {report.PdfPath}");
        sb.AppendLine($"  Verified At: {report.VerifiedAt:yyyy-MM-dd HH:mm:ss} UTC");
        sb.AppendLine($"  Signatures : {report.SignatureCount}");
        sb.AppendLine();

        foreach (var sig in report.Signatures)
        {
            sb.AppendLine($"  ┌─ Signature Field: {sig.FieldName}");
            sb.AppendLine($"  │  Digest Algorithm      : {sig.DigestAlgorithm}");
            sb.AppendLine($"  │  Signer Subject        : {sig.SignerSubject}");
            sb.AppendLine($"  │  Thumbprint (SHA-256)  : {sig.SignerThumbprint}");
            sb.AppendLine($"  │  Signing Time          : {sig.SigningTime?.ToString("yyyy-MM-dd HH:mm:ss") ?? "N/A"}");
            sb.AppendLine($"  │  Cert Valid From        : {sig.CertValidFrom:yyyy-MM-dd}");
            sb.AppendLine($"  │  Cert Valid To          : {sig.CertValidTo:yyyy-MM-dd}");
            sb.AppendLine($"  │");
            sb.AppendLine($"  │  ✔ Crypto Integrity     : {YesNo(sig.IsIntact)}   ← Hash matches (mathematically valid)");
            sb.AppendLine($"  │  ✔ Covers Whole Doc     : {YesNo(sig.CoversWholeDocument)}   ← No content added after signing");
            sb.AppendLine($"  │  ✔ Time Within Validity : {YesNo(sig.IsSigningTimeWithinValidity)}   ← Signed while cert was active");
            sb.AppendLine($"  │  ✔ Trusted Root         : {YesNo(sig.IsTrusted)}   ← Self-signed cert (expected NO)");
            sb.AppendLine($"  └─────────────────────────────────────────────────");
            sb.AppendLine();
        }

        sb.AppendLine("  ── Trust vs Crypto Validity ──────────────────────────");
        sb.AppendLine("  Crypto Valid = signature hash is mathematically intact.");
        sb.AppendLine("  Trusted      = cert issued by a CA in the trust store.");
        sb.AppendLine("  Self-signed certs are NEVER trusted by Adobe by default.");
        sb.AppendLine("  This is expected for test/dev environments.");

        Console.WriteLine(sb.ToString());
    }

    public string ToJson(VerificationReport report)
        => JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });

    // ── Private Helpers ────────────────────────────────────────────────────

    private static IX509Certificate LoadTrustedCert(string cerPath)
    {
        var raw = File.ReadAllBytes(cerPath);
        var bcCert = new Org.BouncyCastle.X509.X509Certificate(
            X509CertificateStructure.GetInstance(
                Asn1Object.FromByteArray(raw)));

        return new X509CertificateBC(bcCert);
    }

    private static bool CheckTrust(IX509Certificate signerCert, IX509Certificate trustedCert)
    {
        try
        {
            // For self-signed certs, issuer == subject
            // A cert is only "trusted" if it was issued by a KNOWN external CA
            // Since we're comparing against our own .cer, it's self-signed = NOT trusted
            var bcSigner = ((X509CertificateBC)signerCert).GetCertificate();
            var bcTrusted = ((X509CertificateBC)trustedCert).GetCertificate();

            // Check if self-signed (issuer == subject)
            bool isSelfSigned = bcSigner.IssuerDN.Equivalent(bcSigner.SubjectDN);
            if (isSelfSigned)
                return false;

            // If not self-signed, verify against trusted cert
            signerCert.Verify(trustedCert.GetPublicKey());
            return true;
        }
        catch
        {
            return false;
        }
    }
    private static string GetThumbprint(IX509Certificate cert)
    {
        var raw = cert.GetEncoded();
        var hash = SHA256.HashData(raw);
        return Convert.ToHexString(hash);
    }

    private static string YesNo(bool value) => value ? "YES" : "NO ";
}