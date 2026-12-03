// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.Linq;
using FluentAssertions;
using Org.BouncyCastle.Security;
using Soverance.Certifactory.Pq;
using Soverance.Certifactory.Scan;
using Soverance.Certifactory.Scan.Remediate;
using Soverance.Certifactory.Scan.Risk;
using Soverance.Certifactory.Scan.Tls;
using Xunit;

namespace Certifactory.Tests.Scan.Risk;

/// <summary>
/// How TLS endpoints score by negotiated key-exchange group, and how remediate
/// treats a tls-scan CBOM. A hybrid key exchange gates to 0 like pure ML-KEM
/// (harvest-now-decrypt-later needs both halves broken); hybrid certificates
/// keep their 0.35 factor.
/// </summary>
public class TlsKexRiskTests
{
    private static readonly DateTime Now = new(2026, 12, 3, 0, 0, 0, DateTimeKind.Utc);

    // One RSA leaf shared by every endpoint: key generation is the slow part.
    private static readonly Lazy<Org.BouncyCastle.X509.X509Certificate> SharedLeaf = new(() =>
    {
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        var cert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.Server, "tls.example.com", "Pass", signer,
            ServerIp: "10.0.0.1", EmailAddress: null, Issuer: null));
        return DotNetUtilities.FromX509Certificate(cert);
    });

    private static TlsEndpointResult Endpoint(string host, string group) => new(
        host, 443, Succeeded: true, TlsVersion: "1.3", CipherSuite: "TLS_AES_128_GCM_SHA256",
        KexGroup: group, Chain: new[] { SharedLeaf.Value }, FailureReason: null);

    private static CbomDocument Doc(params TlsEndpointResult[] endpoints)
        => TlsCbomBuilder.Build(endpoints, "H", "2026-12-03T00:00:00Z", "1.0.0");

    private static AssetRisk ProtocolRisk(RiskAssessment a, string host)
        => a.Assets.Single(x => x.AssetType == "protocol" && x.Name.Contains(host));

    [Fact]
    public void Hybrid_kex_endpoint_scores_zero_and_stays_hybrid()
    {
        var a = RiskScorer.Score(Doc(Endpoint("h", "X25519MLKEM768")), new RiskOptions(), Now);
        var ep = ProtocolRisk(a, "h");

        ep.Score.Should().Be(0);
        ep.Grade.Should().Be('A');
        ep.Readiness.Should().Be(RiskReadiness.Hybrid);
        ep.Factors.ReadinessFactor.Should().Be(0);
        ep.Drivers.Should().ContainSingle()
            .Which.Should().Be("hybrid key exchange (ML-KEM protects recorded traffic)");
    }

    [Fact]
    public void Classical_kex_endpoint_is_unchanged()
    {
        // exposure = 0.40*1.0 (key-establishment) + 0.25*0.5 (tls-endpoint)
        //          + 0.20*1.0 (live endpoint) + 0.15*0.5 (no key size) = 0.80
        var a = RiskScorer.Score(Doc(Endpoint("c", "x25519")), new RiskOptions(), Now);
        var ep = ProtocolRisk(a, "c");

        ep.Score.Should().Be(80.0);
        ep.Readiness.Should().Be(RiskReadiness.Vulnerable);
        ep.Drivers.Should().Contain("harvest-now-decrypt-later exposure");
    }

    [Fact]
    public void Pure_mlkem_endpoint_scores_zero_as_quantum_safe()
    {
        var a = RiskScorer.Score(Doc(Endpoint("p", "mlkem768")), new RiskOptions(), Now);
        var ep = ProtocolRisk(a, "p");

        ep.Score.Should().Be(0);
        ep.Readiness.Should().Be(RiskReadiness.QuantumSafe);
    }

    [Fact]
    public void Hybrid_certificate_keeps_its_transitional_factor()
    {
        var hybridCert = new DiscoveredCertificate(
            SubjectName: "CN=hybrid", IssuerName: "CN=root",
            NotBefore: Now, NotAfter: Now.AddYears(3),
            Sha256Thumbprint: "hy",
            SignatureAlgorithmOid: "1.2.840.113549.1.1.11",
            SubjectKeyAlgorithmOid: "1.2.840.113549.1.1.1",
            SubjectKeySizeBits: 4096,
            IsHybrid: true,
            AltSignatureAlgorithmOid: "2.16.840.1.101.3.4.3.18",
            AltKeyAlgorithmOid: "2.16.840.1.101.3.4.3.18",
            SourceDescription: "hybrid.pfx");
        var doc = CbomBuilder.Build(new[] { hybridCert }, "H", "2026-12-03T00:00:00Z", "1.0.0");

        var cert = RiskScorer.Score(doc, new RiskOptions(), Now).Assets.Single();

        cert.Readiness.Should().Be(RiskReadiness.Hybrid);
        cert.Factors.ReadinessFactor.Should().Be(0.35);
        cert.Score.Should().BeGreaterThan(0);
    }

    [Fact]
    public void Remediate_calls_hybrid_kex_already_hybrid_and_classical_kex_manual_review()
    {
        var plan = RemediationPlanner.Plan(
            Doc(Endpoint("h", "X25519MLKEM768"), Endpoint("c", "x25519")), new RiskOptions(), Now);

        plan.All.Single(i => i.Name.Contains("@ h:")).Action.Should().Be(RemediationAction.AlreadyHybrid);
        plan.All.Single(i => i.Name.Contains("@ c:")).Action.Should().Be(RemediationAction.ManualReview);
    }

    [Fact]
    public void Tls_scan_input_gets_the_network_custody_note()
    {
        var plan = RemediationPlanner.Plan(Doc(Endpoint("h", "x25519")), new RiskOptions(), Now);

        plan.ObservedOverNetwork.Should().BeTrue();
        plan.CustodyPresent.Should().BeFalse();
        foreach (var text in new[] { RemediationRenderer.Table(plan), RemediationRenderer.Markdown(plan) })
        {
            text.Should().Contain("observed over the network");
            text.Should().NotContain("Re-run via");
        }
        RemediationRenderer.Json(plan).Should().Contain("\"observedOverNetwork\": true");
    }

    [Fact]
    public void File_scan_input_keeps_the_original_custody_note()
    {
        var cert = new DiscoveredCertificate(
            SubjectName: "CN=file", IssuerName: "CN=file",
            NotBefore: Now, NotAfter: Now.AddYears(3),
            Sha256Thumbprint: "ff",
            SignatureAlgorithmOid: "1.2.840.113549.1.1.11",
            SubjectKeyAlgorithmOid: "1.2.840.113549.1.1.1",
            SubjectKeySizeBits: 4096,
            IsHybrid: false, AltSignatureAlgorithmOid: null, AltKeyAlgorithmOid: null,
            SourceDescription: "file.crt");
        var doc = CbomBuilder.Build(new[] { cert }, "H", "2026-12-03T00:00:00Z", "1.0.0");

        var plan = RemediationPlanner.Plan(doc, new RiskOptions(), Now);

        plan.ObservedOverNetwork.Should().BeFalse();
        RemediationRenderer.Table(plan).Should().Contain("Re-run via");
    }
}
