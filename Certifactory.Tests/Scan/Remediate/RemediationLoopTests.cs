// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.Collections.Generic;
using System.Linq;
using FluentAssertions;
using Org.BouncyCastle.Security;
using Soverance.Certifactory.Pq;
using Soverance.Certifactory.Scan;
using Soverance.Certifactory.Scan.Remediate;
using Soverance.Certifactory.Scan.Risk;
using Xunit;

namespace Certifactory.Tests.Scan.Remediate;

/// <summary>The plan's advice must work: following it leaves nothing to remediate.</summary>
public class RemediationLoopTests
{
    private static readonly DateTime Now = DateTime.UtcNow;

    private static IssuerInfo Issue(CertificatePurpose purpose, string cn, string algorithm, IssuerInfo? issuer = null)
    {
        var signer = SignerFactory.Create(algorithm);
        signer.GenerateKeyPair();
        var cert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            purpose, cn, "Pass", signer, ServerIp: "10.0.0.1", EmailAddress: null, Issuer: issuer));
        return new IssuerInfo(cert, signer);
    }

    private static RemediationPlan PlanFor(params IssuerInfo[] owned) => RemediationPlanner.Plan(
        CbomBuilder.Build(
            owned.Select(o => CertificateInspector.Inspect(DotNetUtilities.FromX509Certificate(o.Certificate), "t", hasPrivateKey: true)),
            "H", "2026-12-22T00:00:00Z", "1.0.0"),
        new RiskOptions(), Now);

    private static string Target(RemediationPlan plan, string name) =>
        plan.Controllable.Single(i => i.Name == name).Target.ToAlgorithmId();

    [Fact]
    public void Following_the_plan_for_an_rsa_hierarchy_ends_quantum_safe()
    {
        var root = Issue(CertificatePurpose.RootCa, "loop-root", KnownAlgorithms.Rsa4096);
        var leaf = Issue(CertificatePurpose.Server, "loop-web", KnownAlgorithms.Rsa4096, root);
        var plan = PlanFor(root, leaf);

        var newRoot = Issue(CertificatePurpose.RootCa, "loop-root", Target(plan, "CN=loop-root"));
        var newLeaf = Issue(CertificatePurpose.Server, "loop-web", Target(plan, "CN=loop-web"), newRoot);

        var after = PlanFor(newRoot, newLeaf);
        after.Controllable.Should().BeEmpty();
        after.All.Should().OnlyContain(i => i.Action == RemediationAction.None);   // all quantum-safe
        foreach (var text in new[] { RemediationRenderer.Table(plan), RemediationRenderer.Markdown(plan) })
        {
            text.Should().Contain("Reissue CAs first");
            text.Should().Contain("Some clients cannot use ML-DSA certificates yet");
        }
    }

    [Fact]
    public void Following_the_plan_under_a_hybrid_root_ends_hybrid()
    {
        var root = Issue(CertificatePurpose.RootCa, "loop-hroot", KnownAlgorithms.Hybrid);
        var issuing = Issue(CertificatePurpose.IntermediateCa, "loop-issuing", KnownAlgorithms.Rsa4096, root);
        var leaf = Issue(CertificatePurpose.Server, "loop-web", KnownAlgorithms.Rsa4096, issuing);
        var plan = PlanFor(root, issuing, leaf);

        var newIssuing = Issue(CertificatePurpose.IntermediateCa, "loop-issuing", Target(plan, "CN=loop-issuing"), root);
        var newLeaf = Issue(CertificatePurpose.Server, "loop-web", Target(plan, "CN=loop-web"), newIssuing);

        PlanFor(root, newIssuing, newLeaf).All.Should().OnlyContain(i => i.Action == RemediationAction.AlreadyHybrid);
        RemediationRenderer.Table(plan).Should().NotContain("Some clients cannot use ML-DSA");
    }

    [Fact]
    public void Expired_certificates_are_marked_in_every_output()
    {
        var cert = new DiscoveredCertificate(
            SubjectName: "CN=old", IssuerName: "CN=old",
            NotBefore: new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            NotAfter: new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            Sha256Thumbprint: "old", SignatureAlgorithmOid: "1.2.840.113549.1.1.11",
            SubjectKeyAlgorithmOid: "1.2.840.113549.1.1.1", SubjectKeySizeBits: 2048, IsHybrid: false,
            AltSignatureAlgorithmOid: null, AltKeyAlgorithmOid: null, SourceDescription: "t", HasPrivateKey: true);
        var doc = CbomBuilder.Build(new[] { cert }, "H", "2026-12-22T00:00:00Z", "1.0.0");
        var plan = RemediationPlanner.Plan(doc, new RiskOptions(), Now);
        var risk = RiskScorer.Score(doc, new RiskOptions(), Now);

        foreach (var text in new[]
        {
            RemediationRenderer.Table(plan), RemediationRenderer.Markdown(plan),
            RiskReportRenderer.Table(risk), RiskReportRenderer.Markdown(risk)
        })
            text.Should().Contain("CN=old (expired 2021-01-01)");
        RemediationRenderer.Json(plan).Should().Contain("\"expired\": true");
        RiskReportRenderer.Json(risk).Should().Contain("\"expired\": true");
    }

    [Theory]
    [InlineData("1.2")]
    [InlineData("1.0")]
    [InlineData("TLSv1.1")]
    [InlineData("SSL 3.0")]
    public void Tls_before_1_3_is_vulnerable_even_without_a_recorded_group(string version)
    {
        var doc = new CbomDocument
        {
            Components =
            {
                new Component
                {
                    BomRef = "protocol:tls:h:443", Name = "h",
                    CryptoProperties = new CryptoProperties
                    { AssetType = "protocol", ProtocolProperties = new ProtocolProperties { Version = version } }
                }
            }
        };
        var asset = RiskScorer.Score(doc, new RiskOptions(), Now).Assets.Single();
        asset.Readiness.Should().Be(RiskReadiness.Vulnerable);
        asset.Score.Should().Be(80.0);   // same as a TLS 1.3 endpoint with a classical group

        doc.Components[0].CryptoProperties!.ProtocolProperties!.Version = "1.3";
        RiskScorer.Score(doc, new RiskOptions(), Now).Assets.Single().Readiness.Should().Be(RiskReadiness.Unknown);
    }
}
