// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Soverance.Certifactory;
using Soverance.Certifactory.Pq;
using Xunit;

namespace Certifactory.Tests;

/// <summary>`export` PFX → PEM, including the full-chain file servers like nginx expect.</summary>
public class ExportTests
{
    private static (string Path, X509Certificate2 Cert) WriteCa(CertificatePurpose purpose, string name, (X509Certificate2 Cert, string Path)? issuer)
    {
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        IssuerInfo? issuerInfo = issuer is { } i ? new IssuerInfo(i.Cert, Common.LoadCaSigner(i.Cert, i.Path, "Pass")) : null;
        var (_, pfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            purpose, name, "Pass", signer, ServerIp: purpose == CertificatePurpose.Server ? "10.0.0.2" : null,
            EmailAddress: null, Issuer: issuerInfo));
        var path = Path.Combine(Directory.CreateTempSubdirectory().FullName, name + ".pfx");
        File.WriteAllBytes(path, pfx);
        return (path, X509CertificateLoader.LoadPkcs12FromFile(path, "Pass"));
    }

    private static (string Path, X509Certificate2 Cert) WriteRoot(string algorithm, string name)
    {
        var signer = SignerFactory.Create(algorithm);
        signer.GenerateKeyPair();
        var (cert, pfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, name, "Pass", signer, ServerIp: null, EmailAddress: null, Issuer: null));
        var path = Path.Combine(Directory.CreateTempSubdirectory().FullName, name + ".pfx");
        File.WriteAllBytes(path, pfx);
        return (path, cert);
    }

    private static (string Label, byte[] Der) ReadPem(string path)
    {
        var text = File.ReadAllText(path);
        var fields = System.Security.Cryptography.PemEncoding.Find(text);
        return (text[fields.Label].ToString(), Convert.FromBase64String(text[fields.Base64Data].ToString()));
    }

    /// <summary>Proves a private key belongs to a public key: sign with one, verify with the other.</summary>
    private static void AssertKeyPairMatches(string algorithm,
        Org.BouncyCastle.Crypto.AsymmetricKeyParameter privateKey, Org.BouncyCastle.Crypto.AsymmetricKeyParameter publicKey)
    {
        var signer = SignerFactory.Create(algorithm);
        signer.LoadKeyPair(new Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair(publicKey, privateKey));
        var factory = signer.CreateSignatureFactory();
        byte[] message = "certifactory export roundtrip"u8.ToArray();

        var calc = factory.CreateCalculator();
        using (var s = calc.Stream) s.Write(message, 0, message.Length);
        byte[] sig = calc.GetResult().Collect();

        var verifier = new Org.BouncyCastle.Crypto.Operators.Asn1VerifierFactory(
            (Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier)factory.AlgorithmDetails, publicKey).CreateCalculator();
        using (var s = verifier.Stream) s.Write(message, 0, message.Length);
        verifier.GetResult().IsVerified(sig).Should().BeTrue();
    }

    private static Org.BouncyCastle.Asn1.Pkcs.RsaPrivateKeyStructure ParsePkcs1(string pem)
    {
        var fields = System.Security.Cryptography.PemEncoding.Find(pem);
        pem[fields.Label].ToString().Should().Be("RSA PRIVATE KEY");
        return Org.BouncyCastle.Asn1.Pkcs.RsaPrivateKeyStructure.GetInstance(
            Convert.FromBase64String(pem[fields.Base64Data].ToString()));
    }

    [Fact]
    public void Rsa_export_keeps_the_pkcs1_format_and_the_same_key()
    {
        var root = WriteRoot(KnownAlgorithms.Rsa4096, "exp-rsa");
        var outDir = Directory.CreateTempSubdirectory().FullName;
        Cryptography.exportCertificatePem(root.Path, "Pass", outDir);

        // What `export` wrote before PQ support: .NET PKCS#1 key PEM + .NET certificate PEM.
        var dotnet = X509CertificateLoader.LoadPkcs12FromFile(root.Path, "Pass", X509KeyStorageFlags.Exportable);
        var oldPem = dotnet.GetRSAPrivateKey()!.ExportRSAPrivateKeyPem();
        var newPem = File.ReadAllText(Path.Combine(outDir, "exp-rsa.key.pem"));

        var oldKey = ParsePkcs1(oldPem);
        var newKey = ParsePkcs1(newPem);
        oldKey.Modulus.Should().Be(newKey.Modulus);
        oldKey.PublicExponent.Should().Be(newKey.PublicExponent);
        oldKey.Prime1.Should().Be(newKey.Prime1);
        oldKey.Prime2.Should().Be(newKey.Prime2);
        oldKey.Exponent1.Should().Be(newKey.Exponent1);
        oldKey.Exponent2.Should().Be(newKey.Exponent2);
        oldKey.Coefficient.Should().Be(newKey.Coefficient);

        // d is the one field that can differ: Windows CNG recomputes it on PFX import, so the
        // old .NET-based export wrote CNG's d (platform-dependent), while export now writes the
        // d stored in the PFX. Both are valid private exponents for this key: they agree mod
        // λ(n) = lcm(p-1, q-1), which is all RSA requires.
        var p1 = newKey.Prime1.Subtract(Org.BouncyCastle.Math.BigInteger.One);
        var q1 = newKey.Prime2.Subtract(Org.BouncyCastle.Math.BigInteger.One);
        var lambda = p1.Multiply(q1).Divide(p1.Gcd(q1));
        oldKey.PrivateExponent.Mod(lambda).Should().Be(newKey.PrivateExponent.Mod(lambda));

        var stored = (Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters)PfxExporter.ExtractKeyPair(root.Path, "Pass").Private;
        newKey.PrivateExponent.Should().Be(stored.Exponent);   // exactly the key in the PFX
        File.ReadAllText(Path.Combine(outDir, "exp-rsa.crt.pem")).Should().Be(dotnet.ExportCertificatePem());
        File.ReadAllText(Path.Combine(outDir, "exp-rsa.cer")).Should().Be(dotnet.ExportCertificatePem());
        File.Exists(Path.Combine(outDir, "exp-rsa.alt.key.pem")).Should().BeFalse();
    }

    [Theory]
    [InlineData(KnownAlgorithms.MlDsa65)]
    [InlineData(KnownAlgorithms.MlDsa87)]
    [InlineData(KnownAlgorithms.SlhDsa256s)]
    public void Post_quantum_pfx_exports_a_pkcs8_key_that_matches_the_certificate(string algorithm)
    {
        var root = WriteRoot(algorithm, "exp-pq");
        var outDir = Directory.CreateTempSubdirectory().FullName;
        Cryptography.exportCertificatePem(root.Path, "Pass", outDir);

        var (label, der) = ReadPem(Path.Combine(outDir, "exp-pq.key.pem"));
        label.Should().Be("PRIVATE KEY");   // PKCS#8
        var certPublic = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(root.Cert).GetPublicKey();
        AssertKeyPairMatches(algorithm, Org.BouncyCastle.Security.PrivateKeyFactory.CreateKey(der), certPublic);

        PemCerts(Path.Combine(outDir, "exp-pq.crt.pem")).Single().Thumbprint.Should().Be(root.Cert.Thumbprint);
        File.Exists(Path.Combine(outDir, "exp-pq.alt.key.pem")).Should().BeFalse();
    }

    [Fact]
    public void Hybrid_pfx_exports_rsa_key_unchanged_plus_the_ml_dsa_alt_key()
    {
        var root = WriteRoot(KnownAlgorithms.Hybrid, "exp-hyb");
        var outDir = Directory.CreateTempSubdirectory().FullName;
        Cryptography.exportCertificatePem(root.Path, "Pass", outDir);

        // Primary: the RSA key, PKCS#1, exactly as before.
        var (primaryLabel, _) = ReadPem(Path.Combine(outDir, "exp-hyb.key.pem"));
        primaryLabel.Should().Be("RSA PRIVATE KEY");
        using var rsa = System.Security.Cryptography.RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(Path.Combine(outDir, "exp-hyb.key.pem")));
        rsa.ExportParameters(false).Modulus.Should().Equal(root.Cert.GetRSAPublicKey()!.ExportParameters(false).Modulus);

        // Alt: the ML-DSA key, PKCS#8, matching the cert's subjectAltPublicKeyInfo.
        var (altLabel, altDer) = ReadPem(Path.Combine(outDir, "exp-hyb.alt.key.pem"));
        altLabel.Should().Be("PRIVATE KEY");
        var bcCert = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(root.Cert);
        var altSpki = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo.GetInstance(
            bcCert.GetExtensionValue(HybridExtensions.SubjectAltPublicKeyInfoOid).GetOctets());
        AssertKeyPairMatches(KnownAlgorithms.MlDsa65,
            Org.BouncyCastle.Security.PrivateKeyFactory.CreateKey(altDer),
            Org.BouncyCastle.Security.PublicKeyFactory.CreateKey(altSpki));
    }

    [Theory]
    [InlineData(KnownAlgorithms.Rsa4096)]
    [InlineData(KnownAlgorithms.MlDsa65)]
    [InlineData(KnownAlgorithms.Hybrid)]
    public void Testpfx_checks_the_password_for_every_key_type(string algorithm)
    {
        var root = WriteRoot(algorithm, "testpfx-" + algorithm);
        Cryptography.testPfxPassword(root.Path, "Pass").Should().BeTrue();
        Cryptography.testPfxPassword(root.Path, "wrong").Should().BeFalse();
    }

    [Fact]
    public void Testpfx_exit_code_reports_the_result()
    {
        var root = WriteRoot(KnownAlgorithms.Rsa4096, "testpfx-exit");
        var cmd = Soverance.Certifactory.Commands.MiscCommands.BuildTestPfxCommand();
        cmd.Parse(new[] { root.Path, "Pass" }).Invoke().Should().Be(0);
        cmd.Parse(new[] { root.Path, "wrong" }).Invoke().Should().Be(1);
        cmd.Parse(new[] { root.Path + ".missing", "Pass" }).Invoke().Should().Be(1);
    }

    private static List<X509Certificate2> PemCerts(string path)
    {
        var col = new X509Certificate2Collection();
        col.ImportFromPemFile(path);
        return col.Cast<X509Certificate2>().ToList();
    }

    [Fact]
    public void Leaf_from_intermediate_exports_fullchain_leaf_then_intermediate()
    {
        var root = WriteCa(CertificatePurpose.RootCa, "exp-root", null);
        var inter = WriteCa(CertificatePurpose.IntermediateCa, "exp-issuing", (root.Cert, root.Path));
        var leaf = WriteCa(CertificatePurpose.Server, "exp.example.com", (inter.Cert, inter.Path));

        var outDir = Directory.CreateTempSubdirectory().FullName;
        Cryptography.exportCertificatePem(leaf.Path, "Pass", outDir);

        var chain = PemCerts(Path.Combine(outDir, "exp.example.com.fullchain.pem"));
        chain.Select(c => c.Subject).Should().Equal("CN=exp.example.com", "CN=exp-issuing");   // order matters for nginx

        // Existing outputs are unchanged: leaf-only cert files + the private key.
        PemCerts(Path.Combine(outDir, "exp.example.com.crt.pem")).Should().ContainSingle();
        File.Exists(Path.Combine(outDir, "exp.example.com.cer")).Should().BeTrue();
        File.ReadAllText(Path.Combine(outDir, "exp.example.com.key.pem")).Should().Contain("PRIVATE KEY");
    }

    [Fact]
    public void Leaf_from_root_exports_fullchain_with_leaf_only()
    {
        var root = WriteCa(CertificatePurpose.RootCa, "exp-root2", null);
        var leaf = WriteCa(CertificatePurpose.Server, "exp2.example.com", (root.Cert, root.Path));

        var outDir = Directory.CreateTempSubdirectory().FullName;
        Cryptography.exportCertificatePem(leaf.Path, "Pass", outDir);

        PemCerts(Path.Combine(outDir, "exp2.example.com.fullchain.pem"))
            .Select(c => c.Subject).Should().Equal("CN=exp2.example.com");   // roots are never part of a full chain
    }
}
