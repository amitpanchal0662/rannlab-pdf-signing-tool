using iText.Bouncycastle.Crypto;
using iText.Bouncycastle.X509;
using iText.Commons.Bouncycastle.Cert;
using iText.Kernel.Pdf;
using iText.Signatures;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;

namespace RannLab.PDFSigningTool.Services;

public class PdfSigningService
{
    public void SignPdf(
        string inputPdf,
        string outputPdf,
        string pfxPath,
        string password,
        string reason,
        string location,
        string contact)
    {
        // ── Validate inputs ────────────────────────────────────────────────
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPdf,  nameof(inputPdf));
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPdf, nameof(outputPdf));
        ArgumentException.ThrowIfNullOrWhiteSpace(pfxPath,   nameof(pfxPath));
        ArgumentException.ThrowIfNullOrWhiteSpace(password,  nameof(password));

        if (!File.Exists(inputPdf))
            throw new FileNotFoundException("Input PDF not found.", inputPdf);

        if (!File.Exists(pfxPath))
            throw new FileNotFoundException("PFX certificate not found.", pfxPath);

        // ── Block re-signing: fail with clear error ────────────────────────
        using (var checkReader = new PdfReader(inputPdf))
        using (var checkDoc   = new PdfDocument(checkReader))
        {
            var sigUtil  = new SignatureUtil(checkDoc);
            var sigNames = sigUtil.GetSignatureNames();

            if (sigNames.Count > 0)
                throw new InvalidOperationException(
                    $"PDF already contains {sigNames.Count} signature(s). " +
                    $"Re-signing is not permitted. " +
                    $"Existing signatures: {string.Join(", ", sigNames)}. " +
                    $"To add another signature, use a new unsigned PDF.");
        }

        // ── Load PFX via BouncyCastle ──────────────────────────────────────
        var (privateKey, chain) = LoadPfx(pfxPath, password);

        // ── Build external signature ───────────────────────────────────────
        IExternalSignature externalSignature =
            new PrivateKeySignature(new PrivateKeyBC(privateKey), "SHA-256");

        // ── Configure signer properties ────────────────────────────────────
        var signerProperties = new SignerProperties()
            .SetReason(reason)
            .SetLocation(location)
            .SetContact(contact)
            .SetFieldName("Signature1");

        // ── Sign PDF ───────────────────────────────────────────────────────
        using var reader       = new PdfReader(inputPdf);
        using var outputStream = new FileStream(outputPdf, FileMode.Create, FileAccess.Write);

        var signer = new PdfSigner(reader, outputStream, new StampingProperties());
        signer.SetSignerProperties(signerProperties);

        signer.SignDetached(
            new BouncyCastleDigest(),
            externalSignature,
            chain,
            null,   // CRL list
            null,   // OCSP client
            null,   // TSA client
            0,
            PdfSigner.CryptoStandard.CMS);
    }

    // ── Private Helpers ────────────────────────────────────────────────────

    private static (AsymmetricKeyParameter privateKey, IX509Certificate[] chain) LoadPfx(
        string pfxPath,
        string password)
    {
        using var stream = File.OpenRead(pfxPath);

        var pkcs12 = new Pkcs12StoreBuilder().Build();
        pkcs12.Load(stream, password.ToCharArray());

        // Find the alias that has a private key
        string? alias = null;
        foreach (string a in pkcs12.Aliases)
        {
            if (pkcs12.IsKeyEntry(a))
            {
                alias = a;
                break;
            }
        }

        if (alias is null)
            throw new InvalidOperationException("No private key found in PFX file.");

        var privateKey = pkcs12.GetKey(alias).Key;

        var certChain = pkcs12.GetCertificateChain(alias)
            .Select(c => (IX509Certificate)new X509CertificateBC(c.Certificate))
            .ToArray();

        return (privateKey, certChain);
    }
}