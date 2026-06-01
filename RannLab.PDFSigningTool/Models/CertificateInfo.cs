namespace RannLab.PDFSigningTool.Models;

public class CertificateInfo
{
    public string Subject { get; set; } = string.Empty;

    public string Thumbprint { get; set; } = string.Empty;

    public DateTime ExpiryDate { get; set; }
}