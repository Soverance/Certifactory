// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using FluentAssertions;
using Soverance.Certifactory.Commands;
using Soverance.Certifactory.Pq;
using Soverance.Certifactory.Scan;
using Soverance.Certifactory.Scan.Risk;
using Soverance.Certifactory.Scan.Tls;
using Xunit;

namespace Certifactory.Tests.Scan;

/// <summary>Algorithms and sizes from the appendix of NSA advisory PP-26-4956 (December 2026).</summary>
public class CnsaSuiteTests
{
    private const string Rsa = "1.2.840.113549.1.1.1", Ec = "1.2.840.10045.2.1", Pss = "1.2.840.113549.1.1.10";
    private const string RsaSha256 = "1.2.840.113549.1.1.11", RsaSha384 = "1.2.840.113549.1.1.12", RsaSha512 = "1.2.840.113549.1.1.13";
    private const string EcdsaSha256 = "1.2.840.10045.4.3.2", EcdsaSha384 = "1.2.840.10045.4.3.3";
    private const string MlDsa65 = "2.16.840.1.101.3.4.3.18", MlDsa87 = "2.16.840.1.101.3.4.3.19", HashMlDsa87 = "2.16.840.1.101.3.4.3.34";
    private const string Slh256s = "2.16.840.1.101.3.4.3.24", MlKem768 = "2.16.840.1.101.3.4.4.2", MlKem1024 = "2.16.840.1.101.3.4.4.3";
    private const string Ed25519 = "1.3.101.112", Lms = "1.2.840.113549.1.9.16.3.17";

    private static DiscoveredCertificate Cert(string signature, string key, int? size = null, string? curve = null) => new(
        "CN=x", "CN=y", DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddYears(1), Guid.NewGuid().ToString("N"),
        signature, key, size, IsHybrid: false, null, null, "t", SubjectKeyCurve: curve);

    private static CnsaAssessment Assess(DiscoveredCertificate cert)
    {
        var doc = CbomBuilder.Build(new[] { cert }, "H", "2026-12-22T00:00:00Z", "1.0.0");
        return CnsaSuite.Assess(doc.Components.Single(c => c.CryptoProperties?.AssetType == "certificate"), new CbomGraph(doc))!;
    }

    [Theory]
    [InlineData(MlDsa87, MlDsa87, null, null, CnsaLevel.Cnsa2)]
    [InlineData(MlDsa87, MlKem1024, null, null, CnsaLevel.Cnsa2)]
    [InlineData(RsaSha384, Rsa, 3072, null, CnsaLevel.Cnsa1)]
    [InlineData(RsaSha512, Rsa, 4096, null, CnsaLevel.Cnsa1)]
    [InlineData(EcdsaSha384, Ec, null, "P-384", CnsaLevel.Cnsa1)]
    [InlineData(EcdsaSha384, Ec, null, "P-521", CnsaLevel.Cnsa1)]     // named in the advisory's first action
    [InlineData(MlDsa87, Rsa, 4096, null, CnsaLevel.Cnsa1)]           // the weaker half decides
    [InlineData(RsaSha384, MlDsa87, null, null, CnsaLevel.Cnsa1)]
    [InlineData(RsaSha256, Rsa, 4096, null, CnsaLevel.NotListed)]     // hash
    [InlineData(RsaSha384, Rsa, 2048, null, CnsaLevel.NotListed)]     // size
    [InlineData(EcdsaSha256, Ec, null, "P-384", CnsaLevel.NotListed)]
    [InlineData(EcdsaSha384, Ec, null, "P-256", CnsaLevel.NotListed)]
    [InlineData(MlDsa65, MlDsa65, null, null, CnsaLevel.NotListed)]
    [InlineData(MlDsa87, MlKem768, null, null, CnsaLevel.NotListed)]
    [InlineData(HashMlDsa87, MlDsa87, null, null, CnsaLevel.NotListed)]
    [InlineData(Slh256s, Slh256s, null, null, CnsaLevel.NotListed)]
    [InlineData(Ed25519, Ed25519, null, null, CnsaLevel.NotListed)]
    [InlineData(MlDsa87, "1.3.101.110", null, null, CnsaLevel.NotListed)]                  // X25519
    [InlineData("2.16.840.1.101.3.4.3.11", Ec, null, "P-384", CnsaLevel.NotListed)]        // SHA3-384
    [InlineData("2.16.840.1.101.3.4.3.15", Rsa, 4096, null, CnsaLevel.NotListed)]
    [InlineData(RsaSha384, Rsa, null, null, CnsaLevel.Unknown)]       // a CBOM without the size
    [InlineData(EcdsaSha384, Ec, null, null, CnsaLevel.Unknown)]
    [InlineData(MlDsa87, "1.2.3.4", null, null, CnsaLevel.Unknown)]
    public void Certificates(string signature, string key, int? size, string? curve, CnsaLevel expected)
    {
        var assessment = Assess(Cert(signature, key, size, curve));
        assessment.Level.Should().Be(expected);
        (assessment.Reasons.Count == 0).Should().Be(expected == CnsaLevel.Cnsa2);
    }

    [Theory]
    [InlineData("SHA-384", CnsaLevel.Cnsa1)]
    [InlineData("SHA-256", CnsaLevel.NotListed)]
    [InlineData(null, CnsaLevel.Unknown)]
    public void Rsassa_pss_depends_on_its_hash(string? hash, CnsaLevel expected) =>
        Assess(Cert(Pss, Rsa, 4096) with { PssHash = hash }).Level.Should().Be(expected);

    [Fact]
    public void Lms_is_for_signing_software()
    {
        Assess(Cert(MlDsa87, Lms) with { Purpose = "code-signing" }).Level.Should().Be(CnsaLevel.Cnsa2);
        Assess(Cert(MlDsa87, Lms) with { Purpose = "server" }).Level.Should().Be(CnsaLevel.NotListed);
    }

    [Fact]
    public void Reasons_say_what_would_help()
    {
        Assess(Cert(RsaSha256, Rsa, 2048)).Reasons.Should().Equal(
            "signed with RSA with SHA-256; CNSA 1.0 needs SHA-384", "RSA-2048 key; CNSA 1.0 needs at least 3072 bits");
        Assess(Cert(MlDsa65, MlDsa87)).Reasons.Should().Equal(
            "signed with ML-DSA-65; quantum-safe, but CNSA 2.0 lists only ML-DSA-87");
    }

    // --- what Certifactory issues ---

    [Theory]
    [InlineData(KnownAlgorithms.MlDsa87, CnsaLevel.Cnsa2)]
    [InlineData(KnownAlgorithms.Hybrid, CnsaLevel.Cnsa1)]
    [InlineData(KnownAlgorithms.Rsa4096, CnsaLevel.Cnsa1)]
    [InlineData(KnownAlgorithms.EcdsaP384, CnsaLevel.Cnsa1)]
    [InlineData(KnownAlgorithms.MlDsa65, CnsaLevel.NotListed)]
    public void Issued_certificates_are_scanned_at_the_expected_level(string algorithm, CnsaLevel expected)
    {
        var signer = SignerFactory.Create(algorithm);
        signer.GenerateKeyPair();
        var cert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "cnsa", "Pass", signer, ServerIp: null, EmailAddress: null, Issuer: null));
        var found = CertificateInspector.Inspect(Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(cert), "t", true);
        Assess(found).Level.Should().Be(expected);

        var doc = CbomBuilder.Build(new[] { found }, "H", "2026-12-22T00:00:00Z", "1.0.0");
        doc.Components.Single(c => c.CryptoProperties?.AssetType == "certificate").Properties!
            .Should().ContainSingle(p => p.Name == "certifactory:cnsa").Which.Value.Should().Be(CnsaSuite.Id(expected));
    }

    // --- TLS ---

    private static readonly Lazy<Org.BouncyCastle.X509.X509Certificate> Served = new(() =>
    {
        var signer = SignerFactory.Create(KnownAlgorithms.MlDsa87);
        signer.GenerateKeyPair();
        return Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "h", "Pass", signer, ServerIp: null, EmailAddress: null, Issuer: null)));
    });

    private static CbomDocument Endpoint(string version, string? suite, string? group, string? mlKem1024 = null, bool certificate = true) =>
        TlsCbomBuilder.Build(new[]
        {
            new TlsEndpointResult("h", 443, true, version, suite, group,
                certificate ? new[] { Served.Value } : Array.Empty<Org.BouncyCastle.X509.X509Certificate>(), null,
                ChainUnavailableReason: certificate ? null : "t", MlKem1024Group: mlKem1024)
        }, "H", "2026-12-22T00:00:00Z", "1.0.0");

    private static CnsaAssessment AssessEndpoint(CbomDocument doc) =>
        CnsaSuite.Assess(doc.Components.Single(c => c.CryptoProperties?.AssetType == "protocol"), new CbomGraph(doc))!;

    [Theory]
    [InlineData("1.3", "TLS_AES_256_GCM_SHA384", "mlkem1024", CnsaLevel.Cnsa2)]
    [InlineData("1.3", "TLS_AES_256_GCM_SHA384", "secp384r1mlkem1024", CnsaLevel.Cnsa1)]
    [InlineData("1.3", "TLS_AES_256_GCM_SHA384", "secp384r1", CnsaLevel.Cnsa1)]
    [InlineData("1.3", "TLS_AES_256_GCM_SHA384", "x25519mlkem768", CnsaLevel.NotListed)]
    [InlineData("1.3", "TLS_AES_256_GCM_SHA384", "x25519", CnsaLevel.NotListed)]
    [InlineData("1.3", "TLS_AES_128_GCM_SHA256", "mlkem1024", CnsaLevel.NotListed)]
    [InlineData("1.3", "TLS_CHACHA20_POLY1305_SHA256", "secp384r1", CnsaLevel.NotListed)]
    [InlineData("1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", null, CnsaLevel.Unknown)]   // the group isn't visible
    [InlineData("1.2", "TLS_RSA_WITH_AES_256_GCM_SHA384", null, CnsaLevel.Cnsa1)]
    [InlineData("1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "secp384r1", CnsaLevel.Cnsa1)]
    [InlineData("1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "secp256r1", CnsaLevel.NotListed)]
    [InlineData("1.2", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "dh-3072", CnsaLevel.Cnsa1)]
    [InlineData("1.2", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "dh-2048", CnsaLevel.NotListed)]
    [InlineData("1.2", "TLS_DH_anon_WITH_AES_256_GCM_SHA384", "dh-3072", CnsaLevel.NotListed)]
    [InlineData("TLSv1.3", "TLS_AES_256_GCM_SHA384", "mlkem1024", CnsaLevel.Cnsa2)]            // other tools' spellings
    [InlineData("TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384", "secp384r1", CnsaLevel.Cnsa1)]
    [InlineData("TLSv1.2", "AES256-GCM-SHA384", null, CnsaLevel.Cnsa1)]
    [InlineData("TLSv1.2", "AES256-SHA", null, CnsaLevel.NotListed)]
    [InlineData("SSLv3", "RC4-MD5", null, CnsaLevel.NotListed)]
    [InlineData("1.3", "SOMETHING_NEW", "mlkem1024", CnsaLevel.Unknown)]
    [InlineData("1.4", "TLS_AES_256_GCM_SHA384", "mlkem1024", CnsaLevel.Unknown)]
    [InlineData("1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", null, CnsaLevel.NotListed)]
    [InlineData("1.0", "TLS_RSA_WITH_AES_256_CBC_SHA", null, CnsaLevel.NotListed)]
    public void Endpoints(string version, string suite, string? group, CnsaLevel expected)
    {
        var doc = Endpoint(version, suite, group);
        var endpoint = doc.Components.Single(c => c.CryptoProperties?.AssetType == "protocol");
        CnsaSuite.Assess(endpoint, new CbomGraph(doc))!.Level.Should().Be(expected);
        endpoint.Properties!.Should().ContainSingle(p => p.Name == "certifactory:cnsa").Which.Value.Should().Be(CnsaSuite.Id(expected));
    }

    [Fact]
    public void An_endpoint_without_its_certificate_is_not_vouched_for()
    {
        var assessment = AssessEndpoint(Endpoint("1.3", "TLS_AES_256_GCM_SHA384", "mlkem1024", certificate: false));
        assessment.Level.Should().Be(CnsaLevel.Unknown);
        assessment.Reasons.Should().Equal("its certificate isn't recorded");
    }

    [Fact]
    public void The_weakest_cipher_suite_listed_counts()
    {
        var doc = Endpoint("1.2", "TLS_RSA_WITH_AES_256_GCM_SHA384", null);
        doc.Components.Single(c => c.CryptoProperties?.AssetType == "protocol").CryptoProperties!.ProtocolProperties!
            .CipherSuites!.Add(new CipherSuite { Name = "TLS_RSA_WITH_RC4_128_MD5" });
        var assessment = AssessEndpoint(doc);
        assessment.Level.Should().Be(CnsaLevel.NotListed);
        assessment.Reasons.Should().Equal("uses TLS_RSA_WITH_RC4_128_MD5; both suites need AES-256 and SHA-384");
    }

    [Fact]
    public void An_empty_inventory_does_not_pass_the_gate()
    {
        var path = Path.GetTempFileName();
        File.WriteAllText(path, CbomSerializer.Serialize(
            CbomBuilder.Build(Array.Empty<DiscoveredCertificate>(), "H", "2026-12-22T00:00:00Z", "1.0.0")));
        RiskCommand.Build().Parse(new[] { "--input", path, "--require-cnsa", "1.0" }).Invoke().Should().Be(2);
        RiskCommand.Build().Parse(new[] { "--input", path }).Invoke().Should().Be(0);
    }

    [Fact]
    public void An_endpoint_that_also_accepts_ml_kem_1024_says_so()
    {
        var doc = Endpoint("1.3", "TLS_AES_256_GCM_SHA384", "x25519mlkem768", "secp384r1mlkem1024");
        doc.Components.SelectMany(c => c.Properties ?? new List<Property>())
            .Should().ContainSingle(p => p.Name == CnsaSuite.ReasonPropertyName)
            .Which.Value.Should().EndWith("(the server also accepts SecP384r1MLKEM1024)");
    }

    // --- output ---

    [Fact]
    public void Reports_show_the_suites_without_changing_the_score()
    {
        var doc = CbomBuilder.Build(new[] { Cert(MlDsa65, MlDsa65), Cert(MlDsa87, MlDsa87) }, "H", "2026-12-22T00:00:00Z", "1.0.0");
        var risk = RiskScorer.Score(doc, new RiskOptions(), DateTime.UtcNow);
        risk.Assets.Should().OnlyContain(a => a.Score == 0);
        RiskReportRenderer.Table(risk).Should().Contain("NSA CNSA suites: 1 in 2.0, 0 in 1.0 (interim), 1 in neither");
        RiskReportRenderer.Markdown(risk).Should().Contain("| CN=x | signed with ML-DSA-65; quantum-safe, but");
        RiskReportRenderer.Json(risk).Should().Contain("\"level\": \"not-listed\"");

        var summary = ScanSummary.Render(ScanSummary.Compute(doc));
        summary.Should().Contain("NSA CNSA suites (certificates)").And.NotContain("can't tell");
    }

    [Theory]
    [InlineData(MlDsa87, MlDsa87, null, "2.0", 0)]
    [InlineData(RsaSha384, Rsa, 4096, "1.0", 0)]
    [InlineData(RsaSha384, Rsa, 4096, "2.0", 2)]
    [InlineData(RsaSha256, Rsa, 4096, "1.0", 2)]
    [InlineData(RsaSha384, Rsa, null, "1.0", 2)]   // can't be shown to meet it
    public void Risk_gate(string signature, string key, int? size, string suite, int expected)
    {
        var path = Path.GetTempFileName();
        File.WriteAllText(path, CbomSerializer.Serialize(
            CbomBuilder.Build(new[] { Cert(signature, key, size) }, "H", "2026-12-22T00:00:00Z", "1.0.0")));
        RiskCommand.Build().Parse(new[] { "--input", path, "--require-cnsa", suite }).Invoke().Should().Be(expected);
        RiskCommand.Build().Parse(new[] { "--input", path }).Invoke().Should().Be(0);
    }
}
