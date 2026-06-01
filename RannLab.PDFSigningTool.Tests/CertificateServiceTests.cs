using iText.Bouncycastle;
using iText.Bouncycastleconnector;
using iText.Commons;
using RannLab.PDFSigningTool.Services;

namespace RannLab.PDFSigningTool.Tests;

public class CertificateServiceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _pfxPath;
    private readonly string _cerPath;
    private const string Password = "test@123";
    private const string Subject = "CN=Test Signer, O=Test, C=IN";

    public CertificateServiceTests()
    {
        BouncyCastleFactoryCreator.SetFactory(new BouncyCastleFactory());

        _tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(_tempDir);

        _pfxPath = Path.Combine(_tempDir, "test.pfx");
        _cerPath = Path.Combine(_tempDir, "test.cer");
    }

    [Fact]
    public void GenerateCertificate_ShouldCreatePfxFile()
    {
        var service = new CertificateService();
        service.GenerateCertificate(Subject, _pfxPath, _cerPath, Password);

        Assert.True(File.Exists(_pfxPath));
    }

    [Fact]
    public void GenerateCertificate_ShouldCreateCerFile()
    {
        var service = new CertificateService();
        service.GenerateCertificate(Subject, _pfxPath, _cerPath, Password);

        Assert.True(File.Exists(_cerPath));
    }

    [Fact]
    public void GenerateCertificate_ShouldReturnCorrectSubject()
    {
        var service = new CertificateService();
        var result = service.GenerateCertificate(Subject, _pfxPath, _cerPath, Password);

        Assert.Contains("Test Signer", result.Subject);
    }

    [Fact]
    public void GenerateCertificate_ShouldReturnNonEmptyThumbprint()
    {
        var service = new CertificateService();
        var result = service.GenerateCertificate(Subject, _pfxPath, _cerPath, Password);

        Assert.NotEmpty(result.Thumbprint);
    }

    [Fact]
    public void GenerateCertificate_ShouldExpireInOneYear()
    {
        var service = new CertificateService();
        var result = service.GenerateCertificate(Subject, _pfxPath, _cerPath, Password);

        var expectedExpiry = DateTime.UtcNow.AddYears(1);
        Assert.True(result.ExpiryDate <= expectedExpiry.AddDays(1));
        Assert.True(result.ExpiryDate >= expectedExpiry.AddDays(-1));
    }

    [Fact]
    public void GenerateCertificate_WrongPassword_ShouldThrow()
    {
        var service = new CertificateService();
        service.GenerateCertificate(Subject, _pfxPath, _cerPath, Password);

        Assert.Throws<System.Security.Cryptography.CryptographicException>(() =>
     System.Security.Cryptography.X509Certificates.X509CertificateLoader
         .LoadPkcs12FromFile(_pfxPath, "wrongpassword"));
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}