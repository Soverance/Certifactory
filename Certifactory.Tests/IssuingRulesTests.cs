// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.CommandLine;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Security;
using Soverance.Certifactory;
using Soverance.Certifactory.Commands;
using Soverance.Certifactory.Pq;
using Xunit;

namespace Certifactory.Tests;

/// <summary>Rules every issuing command follows. ML-DSA is used where the algorithm doesn't matter: its keys generate instantly.</summary>
public class IssuingRulesTests
{
    private static string TempDir() => Directory.CreateTempSubdirectory().FullName;

    private static (X509Certificate2 Cert, byte[] Pfx, IPqSigner Signer) Build(
        CertificatePurpose purpose, string name, string algorithm = KnownAlgorithms.MlDsa65,
        IssuerInfo? issuer = null, string? org = null, string? ip = null, string[]? sans = null)
    {
        var signer = SignerFactory.Create(algorithm);
        signer.GenerateKeyPair();
        var (cert, pfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            purpose, name, "Pass", signer, ServerIp: ip,
            EmailAddress: purpose == CertificatePurpose.Smime ? "a@example.com" : null,
            Issuer: issuer, Organization: org, SubjectAltNames: sans));
        return (cert, pfx, signer);
    }

    private static IssuerInfo Root(string algorithm = KnownAlgorithms.MlDsa65)
    {
        var (cert, _, signer) = Build(CertificatePurpose.RootCa, "rules-root", algorithm);
        return new IssuerInfo(cert, signer);
    }

    private static int Run(Command command, params string[] args) =>
        command.Parse(args).Invoke(new InvocationConfiguration { EnableDefaultExceptionHandler = false });

    // --- key usage (RFC 9881 section 5, RFC 9909 section 6) ---

    [Theory]
    [InlineData(KnownAlgorithms.MlDsa65)]
    [InlineData(KnownAlgorithms.MlDsa87)]
    [InlineData(KnownAlgorithms.SlhDsa256s)]
    public void Signature_only_keys_never_claim_encipherment(string algorithm)
    {
        var root = Root();
        Usage(Build(CertificatePurpose.Server, "s.example.com", algorithm, root).Cert)
            .Should().Be(X509KeyUsageFlags.DigitalSignature);
        Usage(Build(CertificatePurpose.Smime, "a", algorithm, root).Cert)
            .Should().Be(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation);
    }

    [Theory]
    [InlineData(KnownAlgorithms.Rsa4096)]
    [InlineData(KnownAlgorithms.Hybrid)]   // the primary key is RSA
    public void Rsa_keys_keep_encipherment(string algorithm) =>
        Usage(Build(CertificatePurpose.Server, "s.example.com", algorithm, Root(algorithm)).Cert)
            .Should().Be(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment);

    [Fact]
    public void P384_keys_sign_with_sha384_and_receive_mail_by_key_agreement()
    {
        var root = Root(KnownAlgorithms.EcdsaP384);
        root.Certificate.SignatureAlgorithm.Value.Should().Be("1.2.840.10045.4.3.3");
        Usage(Build(CertificatePurpose.Server, "s.example.com", KnownAlgorithms.EcdsaP384, root).Cert)
            .Should().Be(X509KeyUsageFlags.DigitalSignature);
        Usage(Build(CertificatePurpose.Smime, "a", KnownAlgorithms.EcdsaP384, root).Cert).Should().Be(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation | X509KeyUsageFlags.KeyAgreement);
    }

    // --- default algorithm ---

    [Theory]
    [InlineData(KnownAlgorithms.Hybrid, KnownAlgorithms.Hybrid)]
    [InlineData(KnownAlgorithms.MlDsa87, KnownAlgorithms.MlDsa87)]
    [InlineData(KnownAlgorithms.MlDsa65, KnownAlgorithms.MlDsa87)]
    [InlineData(KnownAlgorithms.SlhDsa256s, KnownAlgorithms.MlDsa87)]
    [InlineData(KnownAlgorithms.Rsa4096, KnownAlgorithms.Rsa4096)]
    [InlineData(KnownAlgorithms.EcdsaP384, KnownAlgorithms.EcdsaP384)]
    public void Default_algorithm_suits_the_issuer(string issuer, string expected) =>
        IssueSupport.DefaultAlgorithm(SignerFactory.Create(issuer)).Should().Be(expected);

    [Fact]
    public void Without_an_algorithm_a_hierarchy_is_hybrid_throughout()
    {
        var dir = TempDir();
        string Pfx(string name) => Path.Combine(dir, name + ".pfx");
        Run(CaCommand.Build(), "Root", "Pass", dir).Should().Be(0);
        Run(IntermediateCommand.Build(), "Issuing", "Pass", Pfx("Root"), "Pass", dir).Should().Be(0);
        Run(ServerCommand.Build(), "s.example.com", "Pass", "", Pfx("Issuing"), "Pass", dir).Should().Be(0);

        foreach (var name in new[] { "Root", "Issuing", "s.example.com" })
            SignerFactory.CreateForCertificate(PfxExporter.LoadCertificate(Pfx(name), "Pass"))
                .Should().BeOfType<HybridSigner>(name).Which.AltSigner.AlgorithmId.Should().Be(KnownAlgorithms.MlDsa87);
    }

    [Fact]
    public void A_p384_ca_reloads_and_issues()
    {
        var dir = TempDir();
        Run(CaCommand.Build(), "Root", "Pass", dir, "--algorithm", KnownAlgorithms.EcdsaP384).Should().Be(0);
        Run(ServerCommand.Build(), "s.example.com", "Pass", "", Path.Combine(dir, "Root.pfx"), "Pass", dir).Should().Be(0);
        var root = DotNetUtilities.FromX509Certificate(PfxExporter.LoadCertificate(Path.Combine(dir, "Root.pfx"), "Pass"));
        var leaf = PfxExporter.LoadCertificate(Path.Combine(dir, "s.example.com.pfx"), "Pass");
        leaf.PublicKey.Oid.Value.Should().Be("1.2.840.10045.2.1");
        DotNetUtilities.FromX509Certificate(leaf).Verify(root.GetPublicKey());
    }

    private static X509KeyUsageFlags Usage(X509Certificate2 cert) =>
        cert.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages;

    // --- issuer checks ---

    [Theory]
    [InlineData(CertificatePurpose.Server)]
    [InlineData(CertificatePurpose.Smime)]
    [InlineData(CertificatePurpose.CodeSigning)]
    [InlineData(CertificatePurpose.IntermediateCa)]
    public void A_leaf_certificate_cannot_issue(CertificatePurpose purpose)
    {
        var (leaf, _, signer) = Build(CertificatePurpose.Server, "leaf.example.com", issuer: Root());
        var act = () => Build(purpose, "child", issuer: new IssuerInfo(leaf, signer));
        act.Should().Throw<ArgumentException>().WithMessage("*'CN=leaf.example.com' is not a CA certificate*");
    }

    [Fact]
    public void An_issuer_outside_its_validity_period_cannot_issue()
    {
        using var key = System.Security.Cryptography.RSA.Create(2048);
        X509Certificate2 Ca(int fromDays, int toDays)
        {
            var request = new CertificateRequest("CN=dated", key,
                System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(fromDays), DateTimeOffset.UtcNow.AddDays(toDays));
        }
        Action Validate(X509Certificate2 ca) =>
            () => CertificateBuilder.ValidateIssuer(CertificatePurpose.Server, new IssuerInfo(ca, Root().Signer), hybridSubject: false);

        Validate(Ca(-100, -50)).Should().Throw<ArgumentException>().WithMessage("*expired on*");
        Validate(Ca(50, 100)).Should().Throw<ArgumentException>().WithMessage("*not valid until*");
        Validate(Ca(-1, 100)).Should().NotThrow();
    }

    [Theory]
    [InlineData("rules-root")]
    [InlineData("RULES-root")]
    public void A_certificate_cannot_share_its_issuers_name(string name)
    {
        var act = () => Build(CertificatePurpose.IntermediateCa, name, issuer: Root());
        act.Should().Throw<ArgumentException>().WithMessage("*same name as its issuer*");
    }

    [Fact]
    public void Even_force_never_overwrites_the_issuing_ca()
    {
        var dir = TempDir();
        var caPath = Path.Combine(dir, "Root.pfx");
        Run(CaCommand.Build(), "Root", "Pass", dir, "--algorithm", KnownAlgorithms.MlDsa65).Should().Be(0);
        var original = File.ReadAllBytes(caPath);

        var act = () => Run(ServerCommand.Build(), "Root", "Pass", "10.0.0.1", caPath, "Pass",
            Path.Combine(dir, "..", Path.GetFileName(dir)), "--algorithm", KnownAlgorithms.MlDsa65, "--force");

        act.Should().Throw<IOException>().WithMessage("*is the issuing CA itself*");
        File.ReadAllBytes(caPath).Should().Equal(original);
    }

    // --- passwords that aren't ASCII ---

    [Theory]
    [InlineData("pässwörd")]
    [InlineData("pa€😀")]   // SHA-256 for the password check, or .NET would refuse it
    public void Non_ascii_passwords_give_a_standard_pfx(string password)
    {
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        var (cert, pfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "utf8", password, signer, ServerIp: null, EmailAddress: null, Issuer: null));

        // .NET is the independent judge of "standard", for reading and for writing.
        using var loaded = X509CertificateLoader.LoadPkcs12(pfx, password,
            X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
        loaded.Thumbprint.Should().Be(cert.Thumbprint);
        loaded.HasPrivateKey.Should().BeTrue();
        PfxExporter.LoadCertificate(pfx, password).Thumbprint.Should().Be(cert.Thumbprint);

        foreach (var pbe in new[]
        {
            new System.Security.Cryptography.PbeParameters(System.Security.Cryptography.PbeEncryptionAlgorithm.Aes256Cbc,
                System.Security.Cryptography.HashAlgorithmName.SHA256, 2000),
            new System.Security.Cryptography.PbeParameters(System.Security.Cryptography.PbeEncryptionAlgorithm.TripleDes3KeyPkcs12,
                System.Security.Cryptography.HashAlgorithmName.SHA1, 2000)
        })
            PfxExporter.LoadCertificate(loaded.ExportPkcs12(pbe, password), password).Thumbprint.Should().Be(cert.Thumbprint);

        var wrong = () => PfxExporter.LoadCertificate(pfx, password + "x");
        wrong.Should().Throw<IOException>();
    }

    [Theory]
    [InlineData("Pass", false)]
    [InlineData("pa€😀", false)]
    [InlineData("😀", false)]
    [InlineData("p😀x", true)]
    public void A_password_dotnet_mishandles_is_recognized(string password, bool rejected)
    {
        Pkcs12Writer.WindowsRejects(password).Should().Be(rejected);
        var signer = SignerFactory.Create(KnownAlgorithms.EcdsaP384);
        signer.GenerateKeyPair();
        var (cert, pfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "utf8", password, signer, ServerIp: null, EmailAddress: null, Issuer: null));
        PfxExporter.LoadCertificate(pfx, password).Thumbprint.Should().Be(cert.Thumbprint);

        // Elsewhere .NET reads the file itself, so SHA-384 is enough.
        var load = () => X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.EphemeralKeySet).Dispose();
        if (rejected && OperatingSystem.IsWindows()) load.Should().Throw<System.Security.Cryptography.CryptographicException>();
        else if (!OperatingSystem.IsMacOS()) load.Should().NotThrow();
    }

    [Fact]
    public void A_pfx_from_an_earlier_version_still_opens()
    {
        // Earlier versions handed BouncyCastle the password unchanged, one byte per character.
        const string password = "pässwörd";
        var (cert, _, signer) = Build(CertificatePurpose.RootCa, "old");
        var store = new Org.BouncyCastle.Pkcs.Pkcs12StoreBuilder()
            .SetKeyAlgorithm(Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers.IdAes256Cbc, Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.IdHmacWithSha256)
            .SetCertAlgorithm(Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers.IdAes256Cbc, Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.IdHmacWithSha256)
            .Build();
        store.SetKeyEntry("old", new Org.BouncyCastle.Pkcs.AsymmetricKeyEntry(signer.KeyPair.Private),
            new[] { new Org.BouncyCastle.Pkcs.X509CertificateEntry(DotNetUtilities.FromX509Certificate(cert)) });
        var ms = new MemoryStream();
        store.Save(ms, password.ToCharArray(), new SecureRandom());

        PfxExporter.LoadCertificate(ms.ToArray(), password).Thumbprint.Should().Be(cert.Thumbprint);
    }

    // --- subjects ---

    [Theory]
    [InlineData("Acme, Inc Root")]
    [InlineData("Evil,O=Injected")]
    [InlineData("a+b=c;\"d\" <e>")]
    [InlineData("#1 Root")]
    [InlineData("\\slash")]
    [InlineData(" padded ")]
    public void Names_are_taken_literally(string name)
    {
        var (root, _, _) = Build(CertificatePurpose.RootCa, name);
        SubjectValues(root).Should().Equal((X509Name.CN.Id, name));
        root.SubjectName.RawData.Should().Equal(root.IssuerName.RawData);
    }

    [Fact]
    public void Smime_subject_is_the_cn_plus_an_optional_organization()
    {
        var root = Root();
        SubjectValues(Build(CertificatePurpose.Smime, "alice", issuer: root).Cert)
            .Should().Equal((X509Name.CN.Id, "alice"));
        SubjectValues(Build(CertificatePurpose.Smime, "alice", issuer: root, org: "Acme, Inc.").Cert)
            .Should().Equal((X509Name.CN.Id, "alice"), (X509Name.O.Id, "Acme, Inc."));
    }

    private static (string, string)[] SubjectValues(X509Certificate2 cert)
    {
        var dn = DotNetUtilities.FromX509Certificate(cert).SubjectDN;
        return dn.GetOidList().Select(o => o.Id).Zip(dn.GetValueList()).ToArray();
    }

    // --- subject alternative names ---

    [Fact]
    public void Server_san_holds_every_name_once()
    {
        var (cert, _, _) = Build(CertificatePurpose.Server, "web.example.com", issuer: Root(), ip: "10.0.0.1",
            sans: new[] { "*.example.com", "WEB.example.com", "10.0.0.1", "2001:db8::1", "api.example.com" });

        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        san.EnumerateDnsNames().Should().Equal("web.example.com", "*.example.com", "api.example.com");
        san.EnumerateIPAddresses().Select(a => a.ToString()).Should().Equal("10.0.0.1", "2001:db8::1");
    }

    [Theory]
    [InlineData("10.0.0.5", null, "10.0.0.5")]                       // an IP name is an IP entry
    [InlineData("müller.example", "xn--mller-kva.example", null)]
    [InlineData("Acme, Inc.", null, null)]                            // not a server's name: only the extra one counts
    public void Server_name_goes_into_the_san_as_what_it_is(string name, string? dns, string? ip)
    {
        var (cert, _, _) = Build(CertificatePurpose.Server, name, issuer: Root(), sans: new[] { "extra.example" });
        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        san.EnumerateDnsNames().Should().Equal(new[] { dns, "extra.example" }.OfType<string>());
        san.EnumerateIPAddresses().Select(a => a.ToString()).Should().Equal(new[] { ip }.OfType<string>());

        if (dns is null && ip is null)
        {
            var act = () => Build(CertificatePurpose.Server, name, issuer: Root());
            act.Should().Throw<ArgumentException>().WithMessage("*not a DNS name or IP address*--san*");
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("two words")]
    [InlineData("300.1.1.1")]
    [InlineData("10.1")]
    [InlineData("a.*.com")]
    [InlineData("https://example.com")]
    [InlineData("-bad.example.com")]
    public void Invalid_san_values_are_refused(string value)
    {
        var act = () => SubjectNames.ParseSan(value);
        act.Should().Throw<ArgumentException>().WithMessage("*not a valid DNS name or IP address*");
    }

    [Theory]
    [InlineData("notanemail")]
    [InlineData("Bob <bob@example.com>")]
    [InlineData("bob@")]
    [InlineData("")]
    public void Invalid_email_is_refused(string value)
    {
        var act = () => SubjectNames.RequireEmail(value);
        act.Should().Throw<ArgumentException>().WithMessage("*not a valid email address*");
    }

    // --- "-alt" in a certificate's own name ---

    [Theory]
    [InlineData(KnownAlgorithms.MlDsa65)]
    [InlineData(KnownAlgorithms.Hybrid)]
    public void A_name_ending_in_alt_gives_a_usable_pfx(string algorithm)
    {
        var (cert, pfx, _) = Build(CertificatePurpose.RootCa, "corp-alt", algorithm);
        PfxExporter.LoadCertificate(pfx, "Pass").Thumbprint.Should().Be(cert.Thumbprint);
        var (_, alt) = PfxExporter.ExtractHybridKeyPairs(pfx, "Pass");
        (alt is not null).Should().Be(algorithm == KnownAlgorithms.Hybrid);

        // The reloaded CA can still issue, which needs the right key(s).
        var path = Path.Combine(TempDir(), "corp-alt.pfx");
        File.WriteAllBytes(path, pfx);
        var leaf = Build(CertificatePurpose.Server, "x.example.com", algorithm,
            new IssuerInfo(cert, Common.LoadCaSigner(cert, path, "Pass"))).Cert;
        DotNetUtilities.FromX509Certificate(leaf).Verify(DotNetUtilities.FromX509Certificate(cert).GetPublicKey());
        if (algorithm == KnownAlgorithms.Hybrid)
            HybridVerifier.VerifyAltSignature(leaf, cert).Should().BeTrue();
    }

    // --- commands ---

    [Fact]
    public void Commands_refuse_to_overwrite_unless_forced()
    {
        var dir = TempDir();
        var ca = new[] { "Root", "Pass", dir, "--algorithm", KnownAlgorithms.MlDsa65 };
        var caPath = Path.Combine(dir, "Root.pfx");
        Run(CaCommand.Build(), ca).Should().Be(0);
        var original = File.ReadAllBytes(caPath);

        Refused(() => Run(CaCommand.Build(), ca));
        File.ReadAllBytes(caPath).Should().Equal(original);

        // The other four, against files that are already there.
        foreach (var name in new[] { "Inter", "srv", "mail", "code" })
            File.WriteAllText(Path.Combine(dir, name + ".pfx"), "keep");
        Refused(() => Run(IntermediateCommand.Build(), "Inter", "Pass", caPath, "Pass", dir));
        Refused(() => Run(ServerCommand.Build(), "srv", "Pass", "", caPath, "Pass", dir));
        Refused(() => Run(SmimeCommand.Build(), "mail", "Pass", "a@example.com", caPath, "Pass", dir));
        Refused(() => Run(CodeSignCommand.Build(), "code", "Pass", caPath, "Pass", dir));

        var pem = Path.Combine(dir, "pem");
        Run(MiscCommands.BuildExportCommand(), caPath, "Pass", pem).Should().Be(0);
        File.WriteAllText(Path.Combine(pem, "Root.key.pem"), "keep");
        File.Delete(Path.Combine(pem, "Root.cer"));
        Refused(() => Run(MiscCommands.BuildExportCommand(), caPath, "Pass", pem));
        File.ReadAllText(Path.Combine(pem, "Root.key.pem")).Should().Be("keep");
        File.Exists(Path.Combine(pem, "Root.cer")).Should().BeFalse("a refused export writes nothing");
        Run(MiscCommands.BuildExportCommand(), caPath, "Pass", pem, "--force").Should().Be(0);
        File.ReadAllText(Path.Combine(pem, "Root.key.pem")).Should().Contain("PRIVATE KEY");

        Run(CaCommand.Build(), ca.Append("--force").ToArray()).Should().Be(0);
        File.ReadAllBytes(caPath).Should().NotEqual(original);

        static void Refused(Action act) => act.Should().Throw<IOException>().WithMessage("*already exists*--force*");
    }

    [Fact]
    public void Bad_input_leaves_nothing_behind()
    {
        var work = TempDir();
        var caPath = Path.Combine(work, "Root.pfx");
        Run(CaCommand.Build(), "Root", "Pass", work, "--algorithm", KnownAlgorithms.MlDsa65).Should().Be(0);
        var outDir = Path.Combine(work, "out");

        Fails(() => Run(CaCommand.Build(), "x", "", outDir), "*must not be empty*");
        Fails(() => Run(CaCommand.Build(), " ", "Pass", outDir), "*name must not be empty*");
        Fails(() => Run(ServerCommand.Build(), "x", "Pass", "notanip", caPath, "Pass", outDir), "*not a valid IP address*");
        Fails(() => Run(ServerCommand.Build(), "x", "Pass", "", caPath, "Pass", outDir, "--san", "a b"), "*not a valid DNS name*");
        Fails(() => Run(SmimeCommand.Build(), "x", "Pass", "nope", caPath, "Pass", outDir), "*not a valid email*");
        Fails(() => Run(ServerCommand.Build(), "x", "Pass", "", caPath, "Pass", outDir, "--algorithm", "hybrid"), "*hybrid issuer CA*");
        Run(CaCommand.Build(), "x", "Pass", outDir, "--algorithm", "bogus").Should().Be(1);

        Directory.Exists(outDir).Should().BeFalse();

        static void Fails(Action act, string message) => act.Should().Throw<Exception>().WithMessage(message);
    }

    [Fact]
    public void Wildcard_certificate_gets_a_portable_file_name_and_its_exact_subject()
    {
        var dir = TempDir();
        Run(CaCommand.Build(), "Root", "Pass", dir, "--algorithm", KnownAlgorithms.MlDsa65);
        Run(ServerCommand.Build(), "*.example.com", "Pass", "", Path.Combine(dir, "Root.pfx"), "Pass", dir,
            "--algorithm", KnownAlgorithms.MlDsa65, "--san", "example.com", "--san", "10.0.0.9").Should().Be(0);

        var cert = PfxExporter.LoadCertificate(Path.Combine(dir, "_wildcard.example.com.pfx"), "Pass");
        cert.Subject.Should().Be("CN=*.example.com");
        cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single()
            .EnumerateDnsNames().Should().Equal("*.example.com", "example.com");
    }
}
