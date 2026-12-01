// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Soverance.Certifactory.Pq;
using Xunit;

namespace Certifactory.Tests;

public class CertificateBuilderTests
{
    [Fact]
    public void Builds_RSA_root_CA_with_self_signed_subject_and_basic_constraints()
    {
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();

        var spec = new CertificateSpec(
            Purpose: CertificatePurpose.RootCa,
            CommonName: "test-root-ca",
            Password: "TestPass",
            Signer: signer,
            ServerIp: null,
            EmailAddress: null,
            Issuer: null);

        X509Certificate2 cert = CertificateBuilder.BuildCertificate(spec);

        cert.Subject.Should().Be("CN=test-root-ca");
        cert.Issuer.Should().Be("CN=test-root-ca");
        var bc = cert.Extensions
            .OfType<X509BasicConstraintsExtension>()
            .Single();
        bc.CertificateAuthority.Should().BeTrue();
    }

    [Fact]
    public void Server_cert_signed_by_CA_chains_correctly()
    {
        var caSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        caSigner.GenerateKeyPair();
        var caSpec = new CertificateSpec(
            CertificatePurpose.RootCa, "chain-test-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null);
        var caCert = CertificateBuilder.BuildCertificate(caSpec);

        var leafSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        leafSigner.GenerateKeyPair();
        var leafSpec = new CertificateSpec(
            CertificatePurpose.Server, "chain-test.example.com", "Pass", leafSigner,
            ServerIp: "10.0.0.1",
            EmailAddress: null,
            Issuer: new IssuerInfo(caCert, caSigner));
        var leaf = CertificateBuilder.BuildCertificate(leafSpec);

        leaf.Issuer.Should().Be("CN=chain-test-ca");
        leaf.Subject.Should().Be("CN=chain-test.example.com");

        leaf.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Should().ContainSingle();
        // Strong AKI assertion: the leaf's AuthorityKeyIdentifier.keyIdentifier
        // MUST equal the CA's SubjectKeyIdentifier — this is what makes the chain
        // actually validate, not just "AKI present somewhere".
        var caSki = caCert.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single()
            .SubjectKeyIdentifierBytes;
        var leafAki = leaf.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().Single();
        leafAki.KeyIdentifier.Should().NotBeNull();
        leafAki.KeyIdentifier!.Value.ToArray().Should().Equal(caSki.ToArray());
        leaf.Extensions.OfType<X509BasicConstraintsExtension>().Single()
            .CertificateAuthority.Should().BeFalse();
    }

    [Fact]
    public void Smime_cert_includes_email_in_san_and_correct_eku()
    {
        var caSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        caSigner.GenerateKeyPair();
        var caCert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "smime-test-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        var leafSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        leafSigner.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.Smime, "alice@example.com", "Pass", leafSigner,
            ServerIp: null,
            EmailAddress: "alice@example.com",
            Issuer: new IssuerInfo(caCert, caSigner)));

        leaf.Subject.Should().Contain("CN=alice@example.com");

        var ekus = leaf.Extensions
            .OfType<X509EnhancedKeyUsageExtension>()
            .Single().EnhancedKeyUsages;
        ekus.OfType<Oid>()
            .Should().Contain(o => o.Value == "1.3.6.1.5.5.7.3.4"); // emailProtection

        var ku = leaf.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages;
        ku.Should().HaveFlag(X509KeyUsageFlags.DigitalSignature);
        ku.Should().HaveFlag(X509KeyUsageFlags.NonRepudiation);
        ku.Should().HaveFlag(X509KeyUsageFlags.KeyEncipherment);
        ku.Should().HaveFlag(X509KeyUsageFlags.DataEncipherment);

        var sanExt = leaf.Extensions.Single(e => e.Oid != null && e.Oid.Value == "2.5.29.17");
        var bcSan = Org.BouncyCastle.Asn1.X509.GeneralNames.GetInstance(
            Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(sanExt.RawData));
        var rfc822Names = bcSan.GetNames()
            .Where(n => n.TagNo == Org.BouncyCastle.Asn1.X509.GeneralName.Rfc822Name)
            .Select(n => n.Name.ToString());
        rfc822Names.Should().Contain("alice@example.com");
    }

    [Fact]
    public void Builds_ML_DSA_root_CA_with_FIPS_204_signature_OID()
    {
        var signer = SignerFactory.Create(KnownAlgorithms.MlDsa65);
        signer.GenerateKeyPair();
        var spec = new CertificateSpec(
            CertificatePurpose.RootCa, "ml-dsa-test-ca", "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: null);
        var cert = CertificateBuilder.BuildCertificate(spec);

        cert.Subject.Should().Be("CN=ml-dsa-test-ca");
        var bc = cert.Extensions
            .OfType<X509BasicConstraintsExtension>()
            .Single();
        bc.CertificateAuthority.Should().BeTrue();
        cert.SignatureAlgorithm.Value.Should().NotBe("1.2.840.113549.1.1.11"); // not RSA-SHA256
        // ML-DSA-65 OID per FIPS 204: 2.16.840.1.101.3.4.3.18
        cert.SignatureAlgorithm.Value.Should().Be("2.16.840.1.101.3.4.3.18");

        // Verify the cert's signature actually validates against its embedded
        // public key — proves OID, key, and signature bytes are mutually
        // consistent (not just that the OID happens to be right).
        var bcCert = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(cert);
        bcCert.Verify(bcCert.GetPublicKey()); // throws on bad sig
    }

    [Fact]
    public void ML_DSA_server_cert_signed_by_ML_DSA_CA_chains()
    {
        var caSigner = SignerFactory.Create(KnownAlgorithms.MlDsa65);
        caSigner.GenerateKeyPair();
        var caCert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "ml-dsa-chain-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        var leafSigner = SignerFactory.Create(KnownAlgorithms.MlDsa65);
        leafSigner.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.Server, "ml-dsa.example.com", "Pass", leafSigner,
            ServerIp: "10.0.0.2",
            EmailAddress: null,
            Issuer: new IssuerInfo(caCert, caSigner)));

        leaf.Subject.Should().Be("CN=ml-dsa.example.com");
        leaf.Issuer.Should().Be("CN=ml-dsa-chain-ca");
        leaf.Extensions.OfType<X509BasicConstraintsExtension>().Single()
            .CertificateAuthority.Should().BeFalse();

        // AKI keyIdentifier matches CA's SKI bytes (proves chain link is real)
        var caSki = caCert.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single()
            .SubjectKeyIdentifierBytes;
        var leafAki = leaf.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().Single();
        leafAki.KeyIdentifier.Should().NotBeNull();
        leafAki.KeyIdentifier!.Value.ToArray().Should().Equal(caSki.ToArray());

        // FIPS 204 ML-DSA-65 OID — better failure diagnostic than the BC verify alone
        leaf.SignatureAlgorithm.Value.Should().Be("2.16.840.1.101.3.4.3.18");

        // BC verify: the leaf's ML-DSA signature is genuinely valid against
        // the CA's ML-DSA public key (proves the chain signature is real)
        var bcLeaf = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(leaf);
        var bcCa = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(caCert);
        bcLeaf.Verify(bcCa.GetPublicKey()); // throws on bad sig
    }

    [Fact]
    public void ML_DSA_smime_cert_signed_by_ML_DSA_CA_chains()
    {
        var caSigner = SignerFactory.Create(KnownAlgorithms.MlDsa65);
        caSigner.GenerateKeyPair();
        var caCert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "ml-dsa-smime-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        var leafSigner = SignerFactory.Create(KnownAlgorithms.MlDsa65);
        leafSigner.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.Smime, "bob@example.com", "Pass", leafSigner,
            ServerIp: null,
            EmailAddress: "bob@example.com",
            Issuer: new IssuerInfo(caCert, caSigner)));

        leaf.Subject.Should().Contain("CN=bob@example.com");
        leaf.Issuer.Should().Be("CN=ml-dsa-smime-ca");

        // emailProtection EKU
        var ekus = leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages;
        ekus.OfType<Oid>().Should().Contain(o => o.Value == "1.3.6.1.5.5.7.3.4");

        // S/MIME KeyUsage flags
        var ku = leaf.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages;
        ku.Should().HaveFlag(X509KeyUsageFlags.DigitalSignature);
        ku.Should().HaveFlag(X509KeyUsageFlags.NonRepudiation);
        ku.Should().HaveFlag(X509KeyUsageFlags.KeyEncipherment);
        ku.Should().HaveFlag(X509KeyUsageFlags.DataEncipherment);

        // Email in rfc822Name SAN slot (per RFC 8551)
        var sanExt = leaf.Extensions.Single(e => e.Oid != null && e.Oid.Value == "2.5.29.17");
        var bcSan = Org.BouncyCastle.Asn1.X509.GeneralNames.GetInstance(
            Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(sanExt.RawData));
        var rfc822Names = bcSan.GetNames()
            .Where(n => n.TagNo == Org.BouncyCastle.Asn1.X509.GeneralName.Rfc822Name)
            .Select(n => n.Name.ToString());
        rfc822Names.Should().Contain("bob@example.com");

        // FIPS 204 ML-DSA-65 OID — better failure diagnostic than the BC verify alone
        leaf.SignatureAlgorithm.Value.Should().Be("2.16.840.1.101.3.4.3.18");

        // BC verify: leaf signature is valid against the CA's public key
        var bcLeaf = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(leaf);
        var bcCa = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(caCert);
        bcLeaf.Verify(bcCa.GetPublicKey()); // throws on bad sig
    }

    [Fact]
    public void BuildCertificateWithPfx_produces_loadable_PFX_for_ML_DSA()
    {
        var signer = SignerFactory.Create(KnownAlgorithms.MlDsa65);
        signer.GenerateKeyPair();
        var (cert, pfxBytes) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "test-mldsa-pfx-roundtrip", "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: null));

        pfxBytes.Should().NotBeNullOrEmpty();
        cert.SignatureAlgorithm.Value.Should().Be("2.16.840.1.101.3.4.3.18");

        // Round-trip the BC-produced bytes back into an X509Certificate2 the way the
        // CLI reloads a CA (public cert via BouncyCastle; keys are never imported
        // into a .NET / OS key store).
        using var reloaded = PfxExporter.LoadCertificate(pfxBytes, "Pass");
        reloaded.Thumbprint.Should().Be(cert.Thumbprint);
        reloaded.Subject.Should().Be("CN=test-mldsa-pfx-roundtrip");
    }

    // Certifactory never imports private keys into the .NET / OS key stores: all key
    // operations go through BouncyCastle, and importing ML-DSA / SLH-DSA keys into the
    // Windows machine key store is refused ("Access denied") for non-admin users on .NET 10.
    // The returned certificate is for inspection only; the PFX bytes are the write path.
    [Theory]
    [InlineData(KnownAlgorithms.Rsa4096)]
    [InlineData(KnownAlgorithms.MlDsa65)]
    [InlineData(KnownAlgorithms.SlhDsa256s)]
    [InlineData(KnownAlgorithms.Hybrid)]
    public void BuildCertificate_returns_a_certificate_without_a_private_key(string algorithm)
    {
        var signer = SignerFactory.Create(algorithm);
        signer.GenerateKeyPair();
        var (cert, pfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "test-no-key-import", "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: null));

        cert.HasPrivateKey.Should().BeFalse();
        PfxExporter.ExtractKeyPair(pfx, "Pass").Private.Should().NotBeNull();   // the key lives in the PFX
    }

    [Fact]
    public void PfxExporter_LoadCertificate_returns_the_key_entry_cert_without_its_key()
    {
        var rootSigner = SignerFactory.Create(KnownAlgorithms.MlDsa87);
        rootSigner.GenerateKeyPair();
        var (_, rootPfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "load-root", "Pass", rootSigner, ServerIp: null, EmailAddress: null, Issuer: null));
        var root = PfxExporter.LoadCertificate(rootPfx, "Pass");
        var rootIssuer = new IssuerInfo(root, SignerFactory.CreateForCertificate(root));
        rootIssuer.Signer.LoadKeyPair(PfxExporter.ExtractKeyPair(rootPfx, "Pass"));

        var interSigner = SignerFactory.Create(KnownAlgorithms.MlDsa65);
        interSigner.GenerateKeyPair();
        var (_, interPfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.IntermediateCa, "load-issuing", "Pass", interSigner, ServerIp: null, EmailAddress: null, Issuer: rootIssuer));
        var inter = PfxExporter.LoadCertificate(interPfx, "Pass");
        var interIssuer = new IssuerInfo(inter, SignerFactory.CreateForCertificate(inter));
        interIssuer.Signer.LoadKeyPair(PfxExporter.ExtractKeyPair(interPfx, "Pass"));

        var leafSigner = SignerFactory.Create(KnownAlgorithms.MlDsa65);
        leafSigner.GenerateKeyPair();
        var (_, leafPfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.Server, "load.example.com", "Pass", leafSigner, ServerIp: "10.0.0.1", EmailAddress: null, Issuer: interIssuer));

        // The leaf PFX also bundles the intermediate; the loader must return the leaf.
        var leaf = PfxExporter.LoadCertificate(leafPfx, "Pass");
        leaf.Subject.Should().Be("CN=load.example.com");
        leaf.HasPrivateKey.Should().BeFalse();

        Action wrongPassword = () => PfxExporter.LoadCertificate(leafPfx, "nope");
        wrongPassword.Should().Throw<Exception>();
    }

    [Theory]
    [InlineData(KnownAlgorithms.MlDsa65, "2.16.840.1.101.3.4.3.18")] // id-ml-dsa-65
    [InlineData(KnownAlgorithms.MlDsa87, "2.16.840.1.101.3.4.3.19")] // id-ml-dsa-87
    public void ML_DSA_CA_roundtrips_through_PFX_and_can_sign_leaves(string caAlgorithm, string caSigOid)
    {
        // Build an ML-DSA CA, write its PFX to disk via the Task 4.4 pathway,
        // then reload via ExtractKeyPair and use the loaded keypair to sign
        // a leaf cert. This is the end-to-end roundtrip the CLI actually does.
        var caSigner = SignerFactory.Create(caAlgorithm);
        caSigner.GenerateKeyPair();
        var (caCert, pfxBytes) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "roundtrip-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        var tempPath = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(tempPath, pfxBytes);

            // Reload as the CLI would
            using var reloaded = PfxExporter.LoadCertificate(tempPath, "Pass");   // as the CLI does

            // Detect algorithm + extract keypair from disk (the path Task 4.5 fixed)
            var detectedSigner = SignerFactory.CreateForCertificate(reloaded);
            detectedSigner.Should().BeOfType<MlDsaSigner>();
            detectedSigner.AlgorithmId.Should().Be(caAlgorithm);
            detectedSigner.LoadKeyPair(PfxExporter.ExtractKeyPair(tempPath, "Pass"));

            // Issue a leaf cert from the reloaded CA
            var leafSigner = SignerFactory.Create(KnownAlgorithms.MlDsa65);
            leafSigner.GenerateKeyPair();
            var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
                CertificatePurpose.Server, "leaf.example.com", "Pass", leafSigner,
                ServerIp: "10.0.0.3",
                EmailAddress: null,
                Issuer: new IssuerInfo(reloaded, detectedSigner)));

            leaf.Issuer.Should().Be("CN=roundtrip-ca");
            leaf.Subject.Should().Be("CN=leaf.example.com");
            leaf.SignatureAlgorithm.Value.Should().Be(caSigOid); // signed with the CA's parameter set

            // Load-bearing: leaf's ML-DSA signature was actually computed with
            // the CA's reloaded private key — proves the round-trip preserves
            // the key correctly.
            var bcLeaf = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(leaf);
            var bcCa = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(reloaded);
            bcLeaf.Verify(bcCa.GetPublicKey()); // throws on bad sig
        }
        finally
        {
            File.Delete(tempPath);
        }
    }

    [Fact]
    public void ExtractKeyPair_works_on_PFX_bytes_directly()
    {
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        var (_, pfxBytes) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "bytes-extract-test", "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: null));

        var keypair = PfxExporter.ExtractKeyPair(pfxBytes, "Pass");
        keypair.Should().NotBeNull();
        keypair.Public.Should().NotBeNull();
        keypair.Private.Should().NotBeNull();
    }

    [Fact]
    public void CreateForCertificate_returns_SlhDsaSigner_for_SLH_DSA_cert()
    {
        var caSigner = SignerFactory.Create(KnownAlgorithms.SlhDsa256s);
        caSigner.GenerateKeyPair();
        var cert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "test-slhdsa-detect", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        SignerFactory.CreateForCertificate(cert).Should().BeOfType<SlhDsaSigner>();
    }

    [Fact]
    public void Builds_SLH_DSA_root_CA_and_chains_to_SLH_DSA_leaf()
    {
        // Build the SLH-DSA root CA
        var caSigner = SignerFactory.Create(KnownAlgorithms.SlhDsa256s);
        caSigner.GenerateKeyPair();
        var caCert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "slh-test-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        // FIPS 205 SLH-DSA-SHA2-256s OID per NIST CSOR (.24, not .20 — that's the 128s variant)
        caCert.Subject.Should().Be("CN=slh-test-ca");
        caCert.SignatureAlgorithm.Value.Should().Be("2.16.840.1.101.3.4.3.24");
        caCert.Extensions.OfType<X509BasicConstraintsExtension>().Single()
            .CertificateAuthority.Should().BeTrue();

        // Verify the CA's signature actually validates against its embedded
        // public key — proves OID, key, and signature bytes are mutually
        // consistent (not just that the OID happens to be right).
        var bcCaCert = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(caCert);
        bcCaCert.Verify(bcCaCert.GetPublicKey()); // throws on bad sig

        // Issue a leaf signed by the SLH-DSA CA
        var leafSigner = SignerFactory.Create(KnownAlgorithms.SlhDsa256s);
        leafSigner.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.Server, "slh.example.com", "Pass", leafSigner,
            ServerIp: "10.0.0.4",
            EmailAddress: null,
            Issuer: new IssuerInfo(caCert, caSigner)));

        leaf.Subject.Should().Be("CN=slh.example.com");
        leaf.Issuer.Should().Be("CN=slh-test-ca");
        leaf.SignatureAlgorithm.Value.Should().Be("2.16.840.1.101.3.4.3.24");
        leaf.Extensions.OfType<X509BasicConstraintsExtension>().Single()
            .CertificateAuthority.Should().BeFalse();

        // AKI keyIdentifier matches CA's SKI bytes (proves chain link is real)
        var caSki = caCert.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single()
            .SubjectKeyIdentifierBytes;
        var leafAki = leaf.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().Single();
        leafAki.KeyIdentifier.Should().NotBeNull();
        leafAki.KeyIdentifier!.Value.ToArray().Should().Equal(caSki.ToArray());

        // BC chain verify: the leaf's SLH-DSA signature is genuinely valid
        // against the CA's SLH-DSA public key (proves the chain signature is real)
        var bcLeaf = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(leaf);
        bcLeaf.Verify(bcCaCert.GetPublicKey()); // throws on bad sig
    }

    [Fact]
    public void Hybrid_cert_PFX_contains_both_primary_and_alt_keys()
    {
        // Build a hybrid CA via the production CertificateBuilder path
        var signer = SignerFactory.Create(KnownAlgorithms.Hybrid);
        signer.GenerateKeyPair();
        var (_, pfxBytes) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "hybrid-pfx-test-ca", "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: null));

        // Re-load via BC's PKCS#12 parser to inspect key entries
        var store = new Org.BouncyCastle.Pkcs.Pkcs12StoreBuilder().Build();
        using var ms = new MemoryStream(pfxBytes);
        store.Load(ms, "Pass".ToCharArray());

        // Both the primary (under the cert's CN) and the alt (under "<CN>-alt")
        // key entries should be present. Note: this test verifies persistence
        // only — Task 6.8 will verify the alt key actually matches the cert's
        // subjectAltPublicKeyInfo extension on reload.
        store.ContainsAlias("hybrid-pfx-test-ca").Should().BeTrue("primary key alias missing");
        store.ContainsAlias("hybrid-pfx-test-ca-alt").Should().BeTrue("alt key alias missing");
        store.IsKeyEntry("hybrid-pfx-test-ca").Should().BeTrue();
        store.IsKeyEntry("hybrid-pfx-test-ca-alt").Should().BeTrue();
    }

    [Fact]
    public void Hybrid_CA_roundtrips_through_PFX_and_can_issue_hybrid_leaves()
    {
        // Build a hybrid CA, persist to disk via the production path, reload from
        // disk, detect that it's hybrid, extract both private keys, then use the
        // reloaded CA to issue a hybrid leaf and verify the leaf's alt sig.
        var caSigner = SignerFactory.Create(KnownAlgorithms.Hybrid);
        caSigner.GenerateKeyPair();
        var (_, pfxBytes) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "hybrid-roundtrip-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        var tempPath = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(tempPath, pfxBytes);

            // Reload as the CLI would
            using var reloaded = PfxExporter.LoadCertificate(tempPath, "Pass");   // as the CLI does

            // Detect: should resolve to a HybridSigner via the alt-extension check
            var detectedSigner = SignerFactory.CreateForCertificate(reloaded);
            detectedSigner.Should().BeOfType<HybridSigner>("hybrid CAs should be detected via subjectAltPublicKeyInfo extension");

            // Load both private keys via ExtractHybridKeyPairs
            var hybridDetected = (HybridSigner)detectedSigner;
            var (primaryKp, altKp) = PfxExporter.ExtractHybridKeyPairs(tempPath, "Pass");
            altKp.Should().NotBeNull("hybrid CA PFX must contain alt private key");
            hybridDetected.PrimarySigner.LoadKeyPair(primaryKp);
            hybridDetected.AltSigner.LoadKeyPair(altKp!);

            // Issue a hybrid leaf from the reloaded CA
            var leafSigner = SignerFactory.Create(KnownAlgorithms.Hybrid);
            leafSigner.GenerateKeyPair();
            var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
                CertificatePurpose.Server, "hybrid-leaf.example.com", "Pass", leafSigner,
                ServerIp: "10.0.0.7",
                EmailAddress: null,
                Issuer: new IssuerInfo(reloaded, hybridDetected)));

            leaf.Issuer.Should().Be("CN=hybrid-roundtrip-ca");

            // Use the 2-arg verify (leaf is not self-signed; alt sig was produced
            // by the reloaded CA's alt private key)
            HybridVerifier.VerifyAltSignature(leaf, reloaded).Should().BeTrue(
                "leaf alt sig must verify against reloaded CA's alt pubkey — proves both keys round-tripped correctly");
        }
        finally
        {
            File.Delete(tempPath);
        }
    }

    [Fact]
    public void CodeSigning_cert_has_codeSigning_eku_no_ms_oids_and_default_org_subject()
    {
        var caSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        caSigner.GenerateKeyPair();
        var caCert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "codesign-test-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        var leafSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        leafSigner.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.CodeSigning, "Soverance Publisher", "Pass", leafSigner,
            ServerIp: null, EmailAddress: null,
            Issuer: new IssuerInfo(caCert, caSigner)));

        // Chains + is a leaf
        leaf.Issuer.Should().Be("CN=codesign-test-ca");
        leaf.Extensions.OfType<X509BasicConstraintsExtension>().Single()
            .CertificateAuthority.Should().BeFalse();

        // KeyUsage = DigitalSignature
        var ku = leaf.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages;
        ku.Should().HaveFlag(X509KeyUsageFlags.DigitalSignature);

        // EKU has standard codeSigning, and NONE of the MS OIDs
        var ekus = leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Single().EnhancedKeyUsages.OfType<Oid>().Select(o => o.Value).ToList();
        ekus.Should().Contain("1.3.6.1.5.5.7.3.3");
        ekus.Should().NotContain("1.3.6.1.4.1.311.2.1.21");
        ekus.Should().NotContain("1.3.6.1.4.1.311.10.3.13");

        // AKI links to CA's SKI (chain is real)
        var caSki = caCert.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single()
            .SubjectKeyIdentifierBytes;
        var leafAki = leaf.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().Single();
        leafAki.KeyIdentifier.Should().NotBeNull();
        leafAki.KeyIdentifier!.Value.ToArray().Should().Equal(caSki.ToArray());

        // Default subject (no --org) carries the Soverance org block
        leaf.Subject.Should().Contain("CN=Soverance Publisher");
        leaf.Subject.Should().Contain("O=Soverance Studios");
    }

    [Fact]
    public void CodeSigning_cert_with_org_uses_org_in_subject()
    {
        var caSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        caSigner.GenerateKeyPair();
        var caCert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "codesign-org-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        var leafSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        leafSigner.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.CodeSigning, "Acme Signer", "Pass", leafSigner,
            ServerIp: null, EmailAddress: null,
            Issuer: new IssuerInfo(caCert, caSigner),
            Organization: "Acme Inc"));

        leaf.Subject.Should().Contain("CN=Acme Signer");
        leaf.Subject.Should().Contain("O=Acme Inc");
        leaf.Subject.Should().NotContain("Soverance Studios");
    }

    [Fact]
    public void CodeSigning_authenticode_adds_ms_oids()
    {
        var caSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        caSigner.GenerateKeyPair();
        var caCert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "codesign-auth-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        var leafSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        leafSigner.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.CodeSigning, "Authenticode Signer", "Pass", leafSigner,
            ServerIp: null, EmailAddress: null,
            Issuer: new IssuerInfo(caCert, caSigner),
            Organization: null, Authenticode: true));

        var ekus = leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Single().EnhancedKeyUsages.OfType<Oid>().Select(o => o.Value).ToList();
        ekus.Should().Contain("1.3.6.1.5.5.7.3.3");        // standard, still present
        ekus.Should().Contain("1.3.6.1.4.1.311.2.1.21");   // MS Individual Code Signing
        ekus.Should().NotContain("1.3.6.1.4.1.311.10.3.13"); // MS Lifetime Signing — deliberately excluded,
                                                               // contradicts the Authenticode timestamping model
    }

    [Fact]
    public void CodeSigning_ML_DSA_cert_signed_by_ML_DSA_CA_chains_and_verifies()
    {
        var caSigner = SignerFactory.Create(KnownAlgorithms.MlDsa65);
        caSigner.GenerateKeyPair();
        var caCert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "codesign-mldsa-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        var leafSigner = SignerFactory.Create(KnownAlgorithms.MlDsa65);
        leafSigner.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.CodeSigning, "PQC Signer", "Pass", leafSigner,
            ServerIp: null, EmailAddress: null,
            Issuer: new IssuerInfo(caCert, caSigner),
            Organization: "Soverance Studios", Authenticode: true));

        leaf.Issuer.Should().Be("CN=codesign-mldsa-ca");
        leaf.Extensions.OfType<X509BasicConstraintsExtension>().Single()
            .CertificateAuthority.Should().BeFalse();
        leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single()
            .EnhancedKeyUsages.OfType<Oid>().Select(o => o.Value)
            .Should().Contain("1.3.6.1.5.5.7.3.3");

        // Leaf's ML-DSA signature genuinely validates against the CA's public key
        var bcLeaf = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(leaf);
        var bcCa = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(caCert);
        bcLeaf.Verify(bcCa.GetPublicKey()); // throws on bad sig
    }

    [Fact]
    public void CodeSigning_org_with_comma_is_single_rdn()
    {
        var caSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        caSigner.GenerateKeyPair();
        var caCert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "codesign-comma-ca", "Pass", caSigner,
            ServerIp: null, EmailAddress: null, Issuer: null));

        var leafSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        leafSigner.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.CodeSigning, "Comma Signer", "Pass", leafSigner,
            ServerIp: null, EmailAddress: null,
            Issuer: new IssuerInfo(caCert, caSigner),
            Organization: "Acme, Inc."));

        // Inspect the DN via BouncyCastle rather than the .NET Subject string —
        // a naive string-interpolated DN would have parsed the comma as an RDN
        // separator, producing a stray "Inc." RDN instead of a single O value.
        var bcLeaf = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(leaf);
        var subjectDn = bcLeaf.SubjectDN;

        var orgValues = subjectDn.GetValueList(Org.BouncyCastle.Asn1.X509.X509Name.O);
        orgValues.Should().ContainSingle()
            .Which.Should().Be("Acme, Inc.");

        var cnValues = subjectDn.GetValueList(Org.BouncyCastle.Asn1.X509.X509Name.CN);
        cnValues.Should().ContainSingle()
            .Which.Should().Be("Comma Signer");

        // No stray RDN from a mis-parsed comma (e.g. an "Inc." attribute value
        // with no OID, or an extra O/CN entry).
        subjectDn.GetOidList().Should().HaveCount(2);
    }
}
