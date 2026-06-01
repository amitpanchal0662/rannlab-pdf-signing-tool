using iText.Bouncycastle;
using iText.Bouncycastleconnector;
using iText.Commons;
using iText.Signatures;
using Microsoft.Extensions.Configuration;
using RannLab.PDFSigningTool.Services;
using Serilog;

// ✅ MUST be first - before any iText operations
BouncyCastleFactoryCreator.SetFactory(new BouncyCastleFactory());

Log.Logger = new LoggerConfiguration()
    .WriteTo.File(
        "Logs/log-.txt",
        rollingInterval: RollingInterval.Day)
    .CreateLogger();

try
{
    // Load configuration
    var config = new ConfigurationBuilder()
        .SetBasePath(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, @"..\..\..\")))
        .AddJsonFile("appsettings.json", optional: false)
        .Build();

    // Read Paths
    var inputPdf  = config["Paths:InputPdf"];
    var outputPdf = config["Paths:OutputPdf"];
    var pfxPath   = config["Paths:PfxPath"];
    var cerPath   = config["Paths:CerPath"];

    // Read Certificate Settings
    var password = config["Certificate:Password"];

    // Read PDF Signature Settings
    var reason   = config["PdfSignature:Reason"];
    var location = config["PdfSignature:Location"];
    var contact  = config["PdfSignature:Contact"];

    // Debug output
    Console.WriteLine($"Input PDF : {inputPdf}");
    Console.WriteLine($"Output PDF: {outputPdf}");
    Console.WriteLine($"PFX Path  : {pfxPath}");
    Console.WriteLine($"CER Path  : {cerPath}");

    // ── Step 1: Generate certificate ───────────────────────────────────────
    var certificateService = new CertificateService();

    var result = certificateService.GenerateCertificate(
        "CN=RannLab Test Signer, O=RannLab, C=IN",
        pfxPath!,
        cerPath!,
        password!);

    Log.Information("Certificate generated successfully.");

    Console.WriteLine($"Subject    : {result.Subject}");
    Console.WriteLine($"Thumbprint : {result.Thumbprint}");
    Console.WriteLine($"Expiry     : {result.ExpiryDate}");
    Console.WriteLine(typeof(PdfSigner).Assembly.FullName);

    // Ensure output directory exists
    Directory.CreateDirectory(
        Path.GetDirectoryName(outputPdf!)!);

    // ── Step 2: Sign PDF ───────────────────────────────────────────────────
    var pdfService = new PdfSigningService();

    pdfService.SignPdf(
        inputPdf!,
        outputPdf!,
        pfxPath!,
        password!,
        reason!,
        location!,
        contact!);

    Console.WriteLine("PDF signed successfully!");
    Log.Information("PDF signed successfully. Output: {Path}", outputPdf);

    // ── Step 2b: Test second signing attempt ───────────────────────────────
    Console.WriteLine("\n── Testing second signing attempt ────────────────────");
    try
    {
        pdfService.SignPdf(
            outputPdf!,   // ← try to sign the already-signed PDF
            outputPdf!,
            pfxPath!,
            password!,
            reason!,
            location!,
            contact!);
    }
    catch (InvalidOperationException ex)
    {
        Console.WriteLine($"✔ Second signing blocked as expected:");
        Console.WriteLine($"  {ex.Message}");
        Log.Warning("Second signing attempt blocked: {Message}", ex.Message);
    }

    // ── Step 3: Verify signed PDF ──────────────────────────────────────────
    Console.WriteLine("\n── Verifying signed PDF ──────────────────────────────");

    var verifyService = new PdfVerificationService();
    var report        = verifyService.Verify(outputPdf!, cerPath!);

    // Print human-readable report
    verifyService.PrintReport(report);

    // Save JSON report
    var json     = verifyService.ToJson(report);
    var jsonPath = Path.Combine(
        Path.GetDirectoryName(outputPdf!)!,
        "verification_report.json");

    File.WriteAllText(jsonPath, json);

    Console.WriteLine($"JSON report saved to: {jsonPath}");
    Log.Information("Verification complete. Report saved to {Path}", jsonPath);
}
catch (Exception ex)
{
    Log.Error(ex, "Error while processing PDF signing");

    Console.WriteLine("ERROR:");
    Console.WriteLine(ex.ToString());
}
finally
{
    Log.CloseAndFlush();
}