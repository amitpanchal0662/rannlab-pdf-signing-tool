using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RannLab.PDFSigningTool.Models;

namespace RannLab.PDFSigningTool.Services;

public class CertificateService
{
    public CertificateInfo GenerateCertificate(
        string subject,
        string pfxPath,
        string cerPath,
        string password)
    {
        using RSA rsa = RSA.Create(2048);

        var request = new CertificateRequest(
            subject,
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature,
                false));

        var eku = new OidCollection();

        eku.Add(
            new Oid("1.3.6.1.5.5.7.3.3"));

        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                eku,
                false));

        var certificate = request.CreateSelfSigned(
            DateTimeOffset.Now,
            DateTimeOffset.Now.AddYears(1));

        byte[] pfxBytes =
            certificate.Export(
                X509ContentType.Pfx,
                password);

        File.WriteAllBytes(
            pfxPath,
            pfxBytes);

        byte[] cerBytes =
            certificate.Export(
                X509ContentType.Cert);

        File.WriteAllBytes(
            cerPath,
            cerBytes);

        return new CertificateInfo
        {
            Subject = certificate.Subject,
            Thumbprint = certificate.Thumbprint ?? string.Empty,
            ExpiryDate = certificate.NotAfter
        };
    }
}