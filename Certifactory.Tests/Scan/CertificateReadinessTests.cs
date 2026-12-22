// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.Linq;
using System.Reflection;
using FluentAssertions;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Soverance.Certifactory.Scan;
using Soverance.Certifactory.Scan.Risk;
using Xunit;

namespace Certifactory.Tests.Scan;

public class CertificateReadinessTests
{
    private const string RsaSig = "1.2.840.113549.1.1.11";
    private const string RsaKey = "1.2.840.113549.1.1.1";
    private const string MlDsa65 = "2.16.840.1.101.3.4.3.18";
    private const string MlDsa87 = "2.16.840.1.101.3.4.3.19";
    private const string Unknown = "1.2.3.4.5";
    private static readonly DateTime Now = new(2026, 12, 22, 0, 0, 0, DateTimeKind.Utc);

    private static CbomDocument Doc(string sigOid, string keyOid, string? altOid = null, int notAfterYear = 2030) =>
        CbomBuilder.Build(new[]
        {
            new DiscoveredCertificate(
                SubjectName: "CN=x", IssuerName: "CN=ca",
                NotBefore: new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                NotAfter: new DateTime(notAfterYear, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                Sha256Thumbprint: "x", SignatureAlgorithmOid: sigOid, SubjectKeyAlgorithmOid: keyOid,
                SubjectKeySizeBits: null, IsHybrid: altOid is not null,
                AltSignatureAlgorithmOid: altOid, AltKeyAlgorithmOid: altOid, SourceDescription: "t")
        }, "H", "2026-12-22T00:00:00Z", "1.0.0");

    private static RiskReadiness Readiness(CbomDocument doc) =>
        new CbomGraph(doc).CertificateReadiness(doc.Components.Single(c => c.BomRef == "cert:x"));

    [Theory]
    [InlineData(MlDsa65, true, RiskReadiness.Unknown)]       // the key may be anything
    [InlineData(MlDsa65, false, RiskReadiness.Unknown)]
    [InlineData(RsaSig, true, RiskReadiness.Vulnerable)]
    [InlineData(RsaSig, false, RiskReadiness.Vulnerable)]    // known from the reference alone
    public void A_certificate_that_omits_its_key_is_never_called_safe(string sigOid, bool listsDependency, RiskReadiness expected)
    {
        var doc = new CbomDocument
        {
            Components =
            {
                new Component { BomRef = "alg", Name = "sig", CryptoProperties = new CryptoProperties { AssetType = "algorithm", Oid = sigOid } },
                new Component
                {
                    BomRef = "cert:x", Name = "x",
                    CryptoProperties = new CryptoProperties
                    { AssetType = "certificate", CertificateProperties = new CertificateProperties { SignatureAlgorithmRef = "alg" } }
                }
            }
        };
        if (listsDependency) doc.Dependencies.Add(new Dependency { Ref = "cert:x", DependsOn = new() { "alg" } });
        Readiness(doc).Should().Be(expected);
    }

    [Theory]
    [InlineData(RsaSig, RsaKey, null, RiskReadiness.Vulnerable)]
    [InlineData(MlDsa87, RsaKey, null, RiskReadiness.Vulnerable)]    // RSA key issued by an ML-DSA CA
    [InlineData(RsaSig, MlDsa65, null, RiskReadiness.Vulnerable)]    // ML-DSA key issued by an RSA CA
    [InlineData(RsaSig, RsaKey, MlDsa65, RiskReadiness.Hybrid)]
    [InlineData(MlDsa87, MlDsa65, null, RiskReadiness.QuantumSafe)]
    [InlineData(MlDsa65, MlDsa65, null, RiskReadiness.QuantumSafe)]
    [InlineData(Unknown, MlDsa65, null, RiskReadiness.Unknown)]
    [InlineData(Unknown, RsaKey, null, RiskReadiness.Vulnerable)]
    public void Worst_of_signature_and_key_decides(string sig, string key, string? alt, RiskReadiness expected)
    {
        var doc = Doc(sig, key, alt);
        Readiness(doc).Should().Be(expected);
        RiskScorer.Score(doc, new RiskOptions(), Now).Assets.Single().Readiness.Should().Be(expected);

        var counts = ScanSummary.Compute(doc, Now);
        counts.Transitional.Should().Be(expected == RiskReadiness.Hybrid ? 1 : 0);
        counts.QuantumSafe.Should().Be(expected == RiskReadiness.QuantumSafe ? 1 : 0);
    }

    [Fact]
    public void Without_algorithm_refs_every_algorithm_counts_as_primary()
    {
        var doc = Doc(RsaSig, RsaKey, MlDsa65);
        var cp = doc.Components.Single(c => c.BomRef == "cert:x").CryptoProperties!.CertificateProperties!;
        cp.SignatureAlgorithmRef = null;
        cp.SubjectPublicKeyRef = null;
        Readiness(doc).Should().Be(RiskReadiness.Vulnerable);
    }

    [Fact]
    public void Expired_certificates_are_flagged_without_changing_the_score()
    {
        var expired = Doc(RsaSig, RsaKey, notAfterYear: 2022);
        var asset = RiskScorer.Score(expired, new RiskOptions(), Now).Assets.Single();
        asset.ExpiredOn.Should().Be("2022-01-01");
        asset.Score.Should().Be(RiskScorer.Score(expired, new RiskOptions(),
            new DateTime(2021, 12, 1, 0, 0, 0, DateTimeKind.Utc)).Assets.Single().Score);

        ScanSummary.Render(ScanSummary.Compute(expired, Now)).Should().Contain("1 expired");
        ScanSummary.Render(ScanSummary.Compute(Doc(RsaSig, RsaKey), Now)).Should().NotContain("expired");
    }

    // The table must agree with BouncyCastle's own OID registry, name for name.
    [Fact]
    public void Every_nist_pqc_oid_is_recognized_under_its_registered_name()
    {
        var registered = typeof(NistObjectIdentifiers).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.FieldType == typeof(DerObjectIdentifier))
            .Select(f => (Name: Normalize(f.Name), Oid: ((DerObjectIdentifier)f.GetValue(null)!).Id))
            .Where(f => f.Name.Contains("mldsa") || f.Name.Contains("slhdsa") || f.Name.Contains("mlkem"))
            .Where(f => System.Text.RegularExpressions.Regex.IsMatch(f.Name, @"\d"))
            .ToList();

        registered.Select(r => r.Oid).Distinct().Should().HaveCount(3 + 12 + 3 + 12 + 3);
        foreach (var (name, oid) in registered)
        {
            var c = QuantumClassifier.Classify(oid);
            c.Readiness.Should().Be(PqReadiness.QuantumSafe, name);
            // BC appends the pre-hash ("...withsha512"), which our display name leaves out.
            name.Should().StartWith(Normalize(c.Name), oid);
            c.Family.Should().Be(name.Contains("slhdsa") ? AlgorithmFamily.HashBased : AlgorithmFamily.ModuleLattice);
            c.NistQuantumSecurityLevel.Should().Be(
                name.Contains("44") ? 2 :
                name.Contains("mlkem512") || (name.Contains("slhdsa") && name.Contains("128")) ? 1 :
                name.Contains("87") || name.Contains("1024") || name.Contains("256s") || name.Contains("256f") ? 5 : 3, name);
        }
    }

    private static string Normalize(string name)
    {
        var n = name.ToLowerInvariant().Replace("_", "").Replace("-", "");
        if (n.StartsWith("id")) n = n[2..];
        return n.StartsWith("alg") ? n[3..] : n;   // id-alg-ml-kem-*
    }
}
