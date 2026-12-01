// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Org.BouncyCastle.Pkcs;
using Soverance.Certifactory;
using Soverance.Certifactory.Pq;
using Xunit;

namespace Certifactory.Tests;

/// <summary>
/// Two-tier hierarchy: root → intermediate (pathLen 0) → leaves. Every CA here goes
/// through a PFX on disk and is reloaded exactly as the CLI does (Common.LoadCaSigner),
/// so the tests exercise the real issuance path.
/// </summary>
public class IntermediateCaTests
{
    private sealed record OnDiskCa(X509Certificate2 Cert, string PfxPath, IPqSigner Signer)
    {
        public IssuerInfo AsIssuer() => new(Cert, Signer);
    }

    private static OnDiskCa Save(X509Certificate2 _, byte[] pfxBytes, string name)
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory().FullName, name + ".pfx");
        File.WriteAllBytes(path, pfxBytes);
        var reloaded = new X509Certificate2(path, "Pass",
            X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable);
        return new OnDiskCa(reloaded, path, Common.LoadCaSigner(reloaded, path, "Pass"));
    }

    private static OnDiskCa Root(string algorithm = KnownAlgorithms.Rsa4096, string name = "Test Root")
    {
        var signer = SignerFactory.Create(algorithm);
        signer.GenerateKeyPair();
        var (cert, pfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, name, "Pass", signer, ServerIp: null, EmailAddress: null, Issuer: null));
        return Save(cert, pfx, name);
    }

    private static (X509Certificate2 Cert, byte[] Pfx) BuildIntermediate(
        OnDiskCa issuer, string algorithm = KnownAlgorithms.Rsa4096, string name = "Test Issuing CA")
    {
        var signer = SignerFactory.Create(algorithm);
        signer.GenerateKeyPair();
        return CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.IntermediateCa, name, "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: issuer.AsIssuer()));
    }

    private static OnDiskCa Intermediate(OnDiskCa issuer, string algorithm = KnownAlgorithms.Rsa4096)
    {
        var (cert, pfx) = BuildIntermediate(issuer, algorithm);
        return Save(cert, pfx, "Test Issuing CA");
    }

    private static (X509Certificate2 Cert, byte[] Pfx) Server(OnDiskCa issuer, string algorithm = KnownAlgorithms.Rsa4096)
    {
        var signer = SignerFactory.Create(algorithm);
        signer.GenerateKeyPair();
        return CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.Server, "leaf.example.com", "Pass", signer,
            ServerIp: "10.0.0.9", EmailAddress: null, Issuer: issuer.AsIssuer()));
    }

    private static List<Org.BouncyCastle.X509.X509Certificate> PfxCertificates(byte[] pfx)
    {
        var store = new Pkcs12StoreBuilder().Build();
        store.Load(new MemoryStream(pfx), "Pass".ToCharArray());
        var certs = new List<Org.BouncyCastle.X509.X509Certificate>();
        foreach (string alias in store.Aliases)
        {
            if (store.IsKeyEntry(alias))
                certs.AddRange(store.GetCertificateChain(alias).Select(e => e.Certificate));
            else if (store.GetCertificate(alias) is { } e)
                certs.Add(e.Certificate);
        }
        return certs.DistinctBy(c => Convert.ToHexString(c.GetEncoded())).ToList();
    }

    private static void VerifySignedBy(X509Certificate2 child, X509Certificate2 parent) =>
        Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(child)
            .Verify(Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(parent).GetPublicKey());

    // ---- the intermediate certificate itself ----

    [Fact]
    public void Intermediate_is_a_pathlen_0_CA_signed_by_its_root()
    {
        var root = Root();
        var (inter, _) = BuildIntermediate(root);

        inter.Subject.Should().Be("CN=Test Issuing CA");
        inter.Issuer.Should().Be("CN=Test Root");

        var bc = inter.Extensions.OfType<X509BasicConstraintsExtension>().Single();
        bc.Critical.Should().BeTrue();
        bc.CertificateAuthority.Should().BeTrue();
        bc.HasPathLengthConstraint.Should().BeTrue();
        bc.PathLengthConstraint.Should().Be(0);   // may issue leaves, never further CAs

        var ku = inter.Extensions.OfType<X509KeyUsageExtension>().Single();
        ku.Critical.Should().BeTrue();
        ku.KeyUsages.Should().Be(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign);

        var rootSki = root.Cert.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single().SubjectKeyIdentifier;
        var aki = inter.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().Single();
        Convert.ToHexString(aki.KeyIdentifier!.Value.ToArray()).Should().Be(rootSki);
        inter.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Should().ContainSingle();

        VerifySignedBy(inter, root.Cert);
    }

    [Fact]
    public void Intermediate_is_valid_for_ten_years_within_its_root()
    {
        var root = Root();
        var (inter, _) = BuildIntermediate(root);

        inter.NotAfter.ToUniversalTime().Should().BeCloseTo(DateTime.UtcNow.AddDays(3650), TimeSpan.FromDays(2));
        inter.NotAfter.Should().BeOnOrBefore(root.Cert.NotAfter);
    }

    [Fact]
    public void Issued_certificates_never_outlive_their_issuer()
    {
        // A 10-year S/MIME leaf from a 10-year intermediate issued moments earlier
        // would overshoot it by the time between the two issuances — it gets clamped.
        var inter = Intermediate(Root());
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.Smime, "Alice", "Pass", signer,
            ServerIp: null, EmailAddress: "alice@example.com", Issuer: inter.AsIssuer()));

        leaf.NotAfter.Should().BeOnOrBefore(inter.Cert.NotAfter);
    }

    // ---- refusals ----

    [Fact]
    public void Intermediate_requires_an_issuer()
    {
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        Action act = () => CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.IntermediateCa, "orphan", "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: null));
        act.Should().Throw<ArgumentException>().WithMessage("*issuing CA*");
    }

    [Fact]
    public void Intermediate_refuses_an_issuer_that_is_not_a_CA()
    {
        var root = Root();
        var (leafCert, leafPfx) = Server(root);
        var leafAsIssuer = Save(leafCert, leafPfx, "leaf");

        Action act = () => BuildIntermediate(leafAsIssuer);
        act.Should().Throw<ArgumentException>().WithMessage("*not a CA*");
    }

    [Fact]
    public void Intermediate_refuses_an_intermediate_issuer_two_tiers_only()
    {
        var inter = Intermediate(Root());
        Action act = () => BuildIntermediate(inter);
        act.Should().Throw<ArgumentException>().WithMessage("*path length*");
    }

    // ---- algorithms ----

    [Fact]
    public void MlDsa87_root_issues_MlDsa65_intermediate_which_issues_a_leaf()
    {
        var root = Root(KnownAlgorithms.MlDsa87);
        var inter = Intermediate(root, KnownAlgorithms.MlDsa65);
        var (leaf, _) = Server(inter, KnownAlgorithms.MlDsa65);

        inter.Cert.SignatureAlgorithm.Value.Should().Be("2.16.840.1.101.3.4.3.19");  // signed by the ML-DSA-87 root
        leaf.SignatureAlgorithm.Value.Should().Be("2.16.840.1.101.3.4.3.18");        // signed by the ML-DSA-65 intermediate
        VerifySignedBy(inter.Cert, root.Cert);
        VerifySignedBy(leaf, inter.Cert);
    }

    // A CA's signer must follow its OWN key algorithm, not the signature algorithm on its
    // cert (that is the issuer's). Self-signed roots hid this: both are always equal there.
    [Theory]
    [InlineData(KnownAlgorithms.MlDsa87, KnownAlgorithms.MlDsa65)]
    [InlineData(KnownAlgorithms.MlDsa87, KnownAlgorithms.Rsa4096)]
    [InlineData(KnownAlgorithms.Rsa4096, KnownAlgorithms.MlDsa87)]
    [InlineData(KnownAlgorithms.Rsa4096, KnownAlgorithms.SlhDsa256s)]
    public void Reloaded_intermediate_signer_matches_its_own_key_algorithm(string rootAlg, string interAlg)
    {
        var inter = Intermediate(Root(rootAlg), interAlg);
        SignerFactory.CreateForCertificate(inter.Cert).AlgorithmId.Should().Be(interAlg);
    }

    [Fact]
    public void Hybrid_root_issues_hybrid_intermediate_which_issues_a_hybrid_leaf()
    {
        var root = Root(KnownAlgorithms.Hybrid);
        var inter = Intermediate(root, KnownAlgorithms.Hybrid);
        var (leaf, _) = Server(inter, KnownAlgorithms.Hybrid);

        inter.Signer.Should().BeOfType<HybridSigner>();
        VerifySignedBy(inter.Cert, root.Cert);
        VerifySignedBy(leaf, inter.Cert);
        HybridVerifier.VerifyAltSignature(leaf, inter.Cert).Should().BeTrue();
    }

    [Fact]
    public void Hybrid_intermediate_requires_a_hybrid_root()
    {
        var root = Root(KnownAlgorithms.Rsa4096);
        Action act = () => BuildIntermediate(root, KnownAlgorithms.Hybrid);
        act.Should().Throw<InvalidOperationException>().WithMessage("*hybrid issuer*");
    }

    // ---- EKU nesting ----
    // Windows treats a CA's EKU extension as a constraint on everything beneath it, so every
    // EKU a Certifactory leaf carries must also appear on its root and its intermediate.

    private static HashSet<string> Ekus(X509Certificate2 c) =>
        c.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single()
            .EnhancedKeyUsages.OfType<System.Security.Cryptography.Oid>().Select(o => o.Value!).ToHashSet();

    [Theory]
    [InlineData(CertificatePurpose.Server, false)]
    [InlineData(CertificatePurpose.Smime, false)]
    [InlineData(CertificatePurpose.CodeSigning, false)]
    [InlineData(CertificatePurpose.CodeSigning, true)]   // --authenticode: MS Individual Code Signing
    public void Every_leaf_eku_is_allowed_by_its_root_and_intermediate(CertificatePurpose purpose, bool authenticode)
    {
        var root = Root();
        var inter = Intermediate(root);
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            purpose, "leaf.example.com", "Pass", signer,
            ServerIp: purpose == CertificatePurpose.Server ? "10.0.0.1" : null,
            EmailAddress: purpose == CertificatePurpose.Smime ? "a@example.com" : null,
            Issuer: inter.AsIssuer(), Authenticode: authenticode));

        Ekus(leaf).Should().BeSubsetOf(Ekus(inter.Cert));
        Ekus(inter.Cert).Should().BeSubsetOf(Ekus(root.Cert));
    }

    [Fact]
    public void Root_and_intermediate_allow_authenticode_individual_code_signing()
    {
        var root = Root();
        var inter = Intermediate(root);
        Ekus(root.Cert).Should().Contain("1.3.6.1.4.1.311.2.1.21");
        Ekus(inter.Cert).Should().Contain("1.3.6.1.4.1.311.2.1.21");
        Ekus(root.Cert).Should().NotContain("1.3.6.1.4.1.311.10.3.13");   // Lifetime Signing stays excluded
    }

    // ---- PFX chain ----

    [Fact]
    public void Leaf_from_an_intermediate_carries_the_intermediate_but_not_the_root()
    {
        var root = Root();
        var inter = Intermediate(root);
        var (leaf, pfx) = Server(inter);

        var subjects = PfxCertificates(pfx).Select(c => c.SubjectDN.ToString()).ToList();
        subjects.Should().BeEquivalentTo(new[] { "CN=leaf.example.com", "CN=Test Issuing CA" });

        // .NET and the key extractor still resolve the leaf + its own key, not the intermediate.
        var loaded = new X509Certificate2(pfx, "Pass", X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable);
        loaded.Subject.Should().Be("CN=leaf.example.com");
        loaded.HasPrivateKey.Should().BeTrue();
        var kp = PfxExporter.ExtractKeyPair(pfx, "Pass");
        kp.Public.Should().Be(Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(leaf).GetPublicKey());
    }

    [Fact]
    public void Leaf_from_a_root_and_the_intermediate_itself_carry_no_extra_certificates()
    {
        var root = Root();
        var (_, leafFromRoot) = Server(root);
        var (_, interPfx) = BuildIntermediate(root);

        PfxCertificates(leafFromRoot).Should().ContainSingle();   // unchanged behavior for two-tier-less setups
        PfxCertificates(interPfx).Should().ContainSingle();       // self-signed roots are never bundled
    }
}
