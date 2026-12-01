// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using FluentAssertions;
using Org.BouncyCastle.Security;
using Soverance.Certifactory.Pq;
using Soverance.Certifactory.Scan;
using Soverance.Certifactory.Scan.Tls;
using Xunit;

namespace Certifactory.Tests.Scan;

/// <summary>
/// The hardness-assumption family tag (certifactory:algorithm:family): emitted on every
/// algorithm component of scan / tls-scan CBOMs, and rolled up by the --summary table.
/// Informational only — it never feeds the risk score.
/// </summary>
public class AlgorithmFamilyTests
{
    private const string FamilyProp = "certifactory:algorithm:family";
    private const string RsaSig = "1.2.840.113549.1.1.11";
    private const string RsaKey = "1.2.840.113549.1.1.1";
    private const string MlDsa65 = "2.16.840.1.101.3.4.3.18";
    private const string SlhDsa256s = "2.16.840.1.101.3.4.3.24";

    private static DiscoveredCertificate Cert(string thumb, string sigOid, string keyOid, string? altOid = null) => new(
        SubjectName: "CN=" + thumb, IssuerName: "CN=root",
        NotBefore: new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        NotAfter: new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        Sha256Thumbprint: thumb, SignatureAlgorithmOid: sigOid,
        SubjectKeyAlgorithmOid: keyOid, SubjectKeySizeBits: null,
        IsHybrid: altOid is not null, AltSignatureAlgorithmOid: altOid, AltKeyAlgorithmOid: altOid,
        SourceDescription: "t");

    private static Org.BouncyCastle.X509.X509Certificate RsaLeaf(string cn)
    {
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        var cert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.Server, cn, "Pass", signer,
            ServerIp: "10.0.0.1", EmailAddress: null, Issuer: null));
        return DotNetUtilities.FromX509Certificate(cert);
    }

    private static TlsEndpointResult Endpoint(string host, string kex) => new(
        host, 443, Succeeded: true, TlsVersion: "1.3", CipherSuite: "TLS_AES_256_GCM_SHA384",
        KexGroup: kex, Chain: new[] { RsaLeaf(host) }, FailureReason: null);

    private static List<string> Families(Component c) =>
        c.Properties?.Where(p => p.Name == FamilyProp).Select(p => p.Value).ToList() ?? new();

    [Fact]
    public void Scan_cbom_tags_every_algorithm_component_with_exactly_one_family()
    {
        var doc = CbomBuilder.Build(new[]
        {
            Cert("a", RsaSig, RsaKey),
            Cert("b", MlDsa65, MlDsa65),
            Cert("c", SlhDsa256s, SlhDsa256s),
            Cert("d", "1.2.3.4.5", "1.2.3.4.5"),
        }, "H", "2026-11-30T00:00:00Z", "1.0.0");

        Families(doc.Components.Single(c => c.BomRef == "alg:" + RsaSig)).Should().Equal(AlgorithmFamily.IntegerFactorization);
        Families(doc.Components.Single(c => c.BomRef == "alg:" + RsaKey)).Should().Equal(AlgorithmFamily.IntegerFactorization);
        Families(doc.Components.Single(c => c.BomRef == "alg:" + MlDsa65)).Should().Equal(AlgorithmFamily.ModuleLattice);
        Families(doc.Components.Single(c => c.BomRef == "alg:" + SlhDsa256s)).Should().Equal(AlgorithmFamily.HashBased);
        Families(doc.Components.Single(c => c.BomRef == "alg:1.2.3.4.5")).Should().Equal(AlgorithmFamily.Unknown);
    }

    [Fact]
    public void Family_tag_is_only_on_algorithm_components()
    {
        var doc = CbomBuilder.Build(new[] { Cert("a", RsaSig, RsaKey) }, "H", "2026-11-30T00:00:00Z", "1.0.0");
        doc.Components
            .Where(c => c.CryptoProperties?.AssetType != "algorithm")
            .SelectMany(Families)
            .Should().BeEmpty();
    }

    [Fact]
    public void Tls_cbom_hybrid_kex_repeats_the_property_once_per_family()
    {
        var doc = TlsCbomBuilder.Build(new[] { Endpoint("h", "X25519MLKEM768"), Endpoint("c", "x25519") },
            "H", "2026-11-30T00:00:00Z", "1.0.0");

        Families(doc.Components.Single(c => c.BomRef == "alg:kex:X25519MLKEM768"))
            .Should().Equal(AlgorithmFamily.EllipticCurveDiscreteLog, AlgorithmFamily.ModuleLattice);
        Families(doc.Components.Single(c => c.BomRef == "alg:kex:x25519"))
            .Should().Equal(AlgorithmFamily.EllipticCurveDiscreteLog);
    }

    [Fact]
    public void Summary_counts_certificates_per_family_via_their_algorithms()
    {
        var doc = CbomBuilder.Build(new[]
        {
            Cert("a", RsaSig, RsaKey),                 // integer-factorization
            Cert("b", MlDsa65, MlDsa65),               // module-lattice
            Cert("c", RsaSig, RsaKey, altOid: MlDsa65) // hybrid: both families, counted once in each
        }, "H", "2026-11-30T00:00:00Z", "1.0.0");

        var families = ScanSummary.Compute(doc).Families;

        families.Should().Equal(
            new FamilyCount(AlgorithmFamily.IntegerFactorization, Certificates: 2, Endpoints: 0),
            new FamilyCount(AlgorithmFamily.ModuleLattice, Certificates: 2, Endpoints: 0));
    }

    [Fact]
    public void Summary_counts_endpoints_by_kex_and_served_leaf_families()
    {
        var doc = TlsCbomBuilder.Build(new[] { Endpoint("h", "X25519MLKEM768"), Endpoint("c", "x25519") },
            "H", "2026-11-30T00:00:00Z", "1.0.0");

        var families = ScanSummary.Compute(doc).Families;

        // Both endpoints serve an RSA leaf (integer-factorization) over an ECDH-based exchange;
        // only the hybrid one also depends on a module lattice.
        families.Should().Equal(
            new FamilyCount(AlgorithmFamily.IntegerFactorization, Certificates: 2, Endpoints: 2),
            new FamilyCount(AlgorithmFamily.EllipticCurveDiscreteLog, Certificates: 0, Endpoints: 2),
            new FamilyCount(AlgorithmFamily.ModuleLattice, Certificates: 0, Endpoints: 1));
    }

    [Fact]
    public void Render_shows_families_block_with_endpoint_column_only_when_endpoints_present()
    {
        var certsOnly = ScanSummary.Render(ScanSummary.Compute(CbomBuilder.Build(
            new[] { Cert("a", RsaSig, RsaKey), Cert("b", MlDsa65, MlDsa65) }, "H", "2026-11-30T00:00:00Z", "1.0.0")));

        certsOnly.Should().Contain("Algorithm families");
        certsOnly.Should().Contain("integer-factorization");
        certsOnly.Should().Contain("module-lattice");
        certsOnly.Should().NotContain("hash-based");   // zero-count families are omitted
        certsOnly.Should().NotContain("endpoints)");

        var withTls = ScanSummary.Render(ScanSummary.Compute(TlsCbomBuilder.Build(
            new[] { Endpoint("h", "X25519MLKEM768") }, "H", "2026-11-30T00:00:00Z", "1.0.0")));

        withTls.Should().Contain("Algorithm families (certificates / endpoints)");
        withTls.Should().Contain("elliptic-curve-discrete-log");
    }
}
