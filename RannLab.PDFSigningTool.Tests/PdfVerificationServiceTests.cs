using iText.Bouncycastle;
using iText.Bouncycastleconnector;
using iText.Commons;
using iText.Kernel.Pdf;
using RannLab.PDFSigningTool.Services;

namespace RannLab.PDFSigningTool.Tests;

public class PdfVerificationServiceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _pfxPath;
    private readonly string _cerPath;
    private readonly string _inputPdf;
    private readonly string _signedPdf;
    private const string Password = "test@123";
    private const string Subject = "CN=Test Signer, O=Test, C=IN";

    public PdfVerificationServiceTests()
    {
        BouncyCastleFactoryCreator.SetFactory(new BouncyCastleFactory());

        _tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(_tempDir);

        _pfxPath = Path.Combine(_tempDir, "test.pfx");
        _cerPath = Path.Combine(_tempDir, "test.cer");
        _inputPdf = Path.Combine(_tempDir, "input.pdf");
        _signedPdf = Path.Combine(_tempDir, "signed.pdf");

        // Create blank PDF
        CreateBlankPdf(_inputPdf);

        // Generate cert and sign PDF
        var certService = new CertificateService();
        certService.GenerateCertificate(Subject, _pfxPath, _cerPath, Password);

        var signService = new PdfSigningService();
        signService.SignPdf(_inputPdf, _signedPdf, _pfxPath, Password,
            "Test", "Test Location", "test@test.com");
    }

    [Fact]
    public void Verify_ShouldDetectOneSignature()
    {
        var service = new PdfVerificationService();
        var report = service.Verify(_signedPdf, _cerPath);

        Assert.Equal(1, report.SignatureCount);
    }

    [Fact]
    public void Verify_ShouldPassCryptoIntegrity()
    {
        var service = new PdfVerificationService();
        var report = service.Verify(_signedPdf, _cerPath);

        Assert.True(report.Signatures[0].IsIntact);
    }

    [Fact]
    public void Verify_ShouldCoverWholeDocument()
    {
        var service = new PdfVerificationService();
        var report = service.Verify(_signedPdf, _cerPath);

        Assert.True(report.Signatures[0].CoversWholeDocument);
    }

    [Fact]
    public void Verify_ShouldReturnNotTrustedForSelfSigned()
    {
        var service = new PdfVerificationService();
        var report = service.Verify(_signedPdf, _cerPath);

        Assert.False(report.Signatures[0].IsTrusted);
    }

    [Fact]
    public void Verify_ShouldReturnCorrectSignerSubject()
    {
        var service = new PdfVerificationService();
        var report = service.Verify(_signedPdf, _cerPath);

        Assert.Contains("Test Signer", report.Signatures[0].SignerSubject);
    }

    [Fact]
    public void Verify_ShouldReturnValidSigningTime()
    {
        var service = new PdfVerificationService();
        var report = service.Verify(_signedPdf, _cerPath);

        Assert.True(report.Signatures[0].IsSigningTimeWithinValidity);
    }

    [Fact]
    public void Verify_MissingPdf_ShouldThrow()
    {
        var service = new PdfVerificationService();

        Assert.Throws<FileNotFoundException>(() =>
            service.Verify("nonexistent.pdf", _cerPath));
    }

    [Fact]
    public void Verify_MissingCer_ShouldThrow()
    {
        var service = new PdfVerificationService();

        Assert.Throws<FileNotFoundException>(() =>
            service.Verify(_signedPdf, "nonexistent.cer"));
    }

    [Fact]
    public void SignPdf_AlreadySigned_ShouldThrow()
    {
        var signService = new PdfSigningService();

        Assert.Throws<InvalidOperationException>(() =>
            signService.SignPdf(_signedPdf, _signedPdf, _pfxPath, Password,
                "Test", "Location", "contact@test.com"));
    }

    [Fact]
    public void ToJson_ShouldReturnValidJson()
    {
        var service = new PdfVerificationService();
        var report = service.Verify(_signedPdf, _cerPath);
        var json = service.ToJson(report);

        Assert.NotEmpty(json);
        Assert.NotEmpty(json);
        Assert.Contains("signatures", json, StringComparison.OrdinalIgnoreCase);
    }

    private static void CreateBlankPdf(string path)
    {
        using var writer = new PdfWriter(path);
        using var pdf = new PdfDocument(writer);
        pdf.AddNewPage();
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}