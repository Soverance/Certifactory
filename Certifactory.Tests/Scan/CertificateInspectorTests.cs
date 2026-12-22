// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using FluentAssertions;
using Org.BouncyCastle.Security;
using Soverance.Certifactory.Pq;
using Soverance.Certifactory.Scan;
using Xunit;

namespace Certifactory.Tests.Scan;

public class CertificateInspectorTests
{
    private static Org.BouncyCastle.X509.X509Certificate Mint(string algorithm, string cn)
    {
        var signer = SignerFactory.Create(algorithm);
        signer.GenerateKeyPair();
        var cert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, cn, "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: null));
        return DotNetUtilities.FromX509Certificate(cert);
    }

    [Fact]
    public void Inspects_rsa_root_ca_fields()
    {
        var bc = Mint(KnownAlgorithms.Rsa4096, "inspect-rsa");
        var d = CertificateInspector.Inspect(bc, "test.pem", hasPrivateKey: false);

        d.SubjectName.Should().Contain("inspect-rsa");
        d.IssuerName.Should().Contain("inspect-rsa"); // self-signed
        d.SignatureAlgorithmOid.Should().Be("1.2.840.113549.1.1.12");
        d.SubjectKeyAlgorithmOid.Should().Be("1.2.840.113549.1.1.1");
        d.SubjectKeySizeBits.Should().Be(4096);
        d.IsHybrid.Should().BeFalse();
        d.Sha256Thumbprint.Should().MatchRegex("^[0-9a-f]{64}$");
        var expectedThumb = System.Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(bc.GetEncoded())).ToLowerInvariant();
        d.Sha256Thumbprint.Should().Be(expectedThumb);
        d.AltSignatureAlgorithmOid.Should().BeNull();
        d.AltKeyAlgorithmOid.Should().BeNull();
        d.SourceDescription.Should().Be("test.pem");
    }

    [Theory]
    [InlineData(CertificatePurpose.RootCa, null)]
    [InlineData(CertificatePurpose.Server, "server")]
    [InlineData(CertificatePurpose.Smime, "email")]
    [InlineData(CertificatePurpose.CodeSigning, "code-signing")]
    public void Records_what_a_leaf_is_for(CertificatePurpose purpose, string? expected)
    {
        IssuerInfo Issue(CertificatePurpose p, IssuerInfo? issuer)
        {
            var signer = SignerFactory.Create(KnownAlgorithms.MlDsa65);
            signer.GenerateKeyPair();
            return new IssuerInfo(CertificateBuilder.BuildCertificate(new CertificateSpec(
                p, p.ToString(), "Pass", signer, ServerIp: null, EmailAddress: "a@example.com", Issuer: issuer)), signer);
        }
        var root = Issue(CertificatePurpose.RootCa, null);
        var cert = purpose == CertificatePurpose.RootCa ? root : Issue(purpose, root);

        var d = CertificateInspector.Inspect(DotNetUtilities.FromX509Certificate(cert.Certificate), "src", hasPrivateKey: true);
        d.Purpose.Should().Be(expected);
        CbomBuilder.Build(new[] { d }, "h", "2026-01-01T00:00:00Z", "1.0.0").Components
            .SelectMany(c => c.Properties ?? new()).SingleOrDefault(p => p.Name == "certifactory:certificate:purpose")?.Value
            .Should().Be(expected);
    }

    [Fact]
    public void A_malformed_extension_counts_as_absent()
    {
        var signer = SignerFactory.Create(KnownAlgorithms.MlDsa65);
        signer.GenerateKeyPair();
        var gen = new Org.BouncyCastle.X509.X509V3CertificateGenerator();
        gen.SetSerialNumber(Org.BouncyCastle.Math.BigInteger.One);
        gen.SetSubjectDN(new Org.BouncyCastle.Asn1.X509.X509Name("CN=odd"));
        gen.SetIssuerDN(new Org.BouncyCastle.Asn1.X509.X509Name("CN=odd"));
        gen.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        gen.SetNotAfter(DateTime.UtcNow.AddDays(1));
        gen.SetPublicKey(signer.KeyPair.Public);
        // Alternative key, alternative signature algorithm, extended key usage. (A malformed key
        // usage or basic constraints never gets this far: BouncyCastle refuses the certificate.)
        foreach (var oid in new[] { "2.5.29.72", "2.5.29.73", "2.5.29.37" })
            gen.AddExtension(oid, false, Org.BouncyCastle.Asn1.DerNull.Instance);
        var cert = gen.Generate(new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory("ML-DSA-65", signer.KeyPair.Private));

        var d = CertificateInspector.TryInspect(cert, "src", hasPrivateKey: false, out var error);

        error.Should().BeNull();
        d!.SubjectName.Should().Be("CN=odd");
        d.IsHybrid.Should().BeFalse();
        d.Purpose.Should().BeNull();
    }

    [Fact]
    public void Inspects_ml_dsa_cert_with_null_key_size()
    {
        var bc = Mint(KnownAlgorithms.MlDsa65, "inspect-mldsa");
        var d = CertificateInspector.Inspect(bc, "src", hasPrivateKey: false);

        d.SignatureAlgorithmOid.Should().Be("2.16.840.1.101.3.4.3.18");
        d.SubjectKeySizeBits.Should().BeNull(); // not an RSA modulus
        d.IsHybrid.Should().BeFalse();
        d.AltSignatureAlgorithmOid.Should().BeNull();
        d.AltKeyAlgorithmOid.Should().BeNull();
    }

    [Fact]
    public void Detects_hybrid_cert_and_reads_alt_algorithm_oids()
    {
        var bc = Mint(KnownAlgorithms.Hybrid, "inspect-hybrid");
        var d = CertificateInspector.Inspect(bc, "src", hasPrivateKey: false);

        d.IsHybrid.Should().BeTrue();
        d.SignatureAlgorithmOid.Should().Be("1.2.840.113549.1.1.12");      // classical primary
        d.AltSignatureAlgorithmOid.Should().Be("2.16.840.1.101.3.4.3.19"); // ML-DSA-87 alt
        d.AltKeyAlgorithmOid.Should().Be("2.16.840.1.101.3.4.3.19");
    }

    private static Org.BouncyCastle.X509.X509Certificate BuildBc(CertificatePurpose purpose, string cn)
    {
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        var cert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            purpose, cn, "Pass", signer,
            ServerIp: "10.0.0.1",
            EmailAddress: purpose == CertificatePurpose.Smime ? "u@example.com" : null,
            Issuer: null));
        return DotNetUtilities.FromX509Certificate(cert);
    }

    [Fact]
    public void Inspect_flags_root_ca_and_reads_cert_sign_key_usage()
    {
        var bc = BuildBc(CertificatePurpose.RootCa, "root");
        var d = CertificateInspector.Inspect(bc, "root.pfx", hasPrivateKey: false);

        d.IsCertificateAuthority.Should().BeTrue();
        d.KeyUsages.Should().NotBeNull();
        d.KeyUsages![5].Should().BeTrue(); // keyCertSign
        d.KeyUsages![6].Should().BeTrue(); // cRLSign
        d.KeyUsages![2].Should().BeFalse(); // keyEncipherment not set on the CA
    }

    [Fact]
    public void Inspect_flags_server_leaf_and_reads_encipherment_key_usage()
    {
        var bc = BuildBc(CertificatePurpose.Server, "leaf.example.com");
        var d = CertificateInspector.Inspect(bc, "leaf.pfx", hasPrivateKey: false);

        d.IsCertificateAuthority.Should().BeFalse();
        d.KeyUsages.Should().NotBeNull();
        d.KeyUsages![0].Should().BeTrue(); // digitalSignature
        d.KeyUsages![2].Should().BeTrue(); // keyEncipherment
    }
}
