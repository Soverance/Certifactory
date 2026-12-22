// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Soverance.Certifactory.Pq;
using Xunit;

namespace Certifactory.Tests;

/// <summary>
/// Certifactory PFX files must protect both the private key and the certificates with
/// PBES2 + AES-256-CBC — never the legacy PKCS#12 PBE schemes (RC2-40, 3DES), which
/// OpenSSL 3 only reads with -legacy and which are cryptographically obsolete.
/// </summary>
public class PfxEncryptionTests
{
    // DER contents of the legacy PKCS#12 PBE arc 1.2.840.113549.1.12.1 (pbeWithSHAAnd...: RC4, 3DES, RC2).
    private static readonly byte[] LegacyPkcs12PbeArc = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01 };

    private static byte[] OidContents(DerObjectIdentifier oid) => oid.GetEncoded()[2..];   // strip tag + length

    private static int CountOccurrences(byte[] haystack, byte[] needle)
    {
        int count = 0;
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
            if (haystack.AsSpan(i, needle.Length).SequenceEqual(needle)) count++;
        return count;
    }

    private static byte[] RootPfx(string algorithm)
    {
        var signer = SignerFactory.Create(algorithm);
        signer.GenerateKeyPair();
        var (_, pfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "enc-test", "Pass", signer, ServerIp: null, EmailAddress: null, Issuer: null));
        return pfx;
    }

    [Theory]
    [InlineData(KnownAlgorithms.Rsa4096)]
    [InlineData(KnownAlgorithms.MlDsa65)]
    [InlineData(KnownAlgorithms.Hybrid)]   // two key entries (primary + "-alt")
    public void Pfx_uses_pbes2_aes256_and_no_legacy_pbe(string algorithm)
    {
        var pfx = RootPfx(algorithm);

        CountOccurrences(pfx, LegacyPkcs12PbeArc).Should().Be(0, "no RC2/3DES/RC4 PKCS#12 PBE may be used");

        // One PBES2 + AES-256-CBC wrapping for the certificate bag container, plus one per shrouded key.
        int keyEntries = algorithm == KnownAlgorithms.Hybrid ? 2 : 1;
        CountOccurrences(pfx, OidContents(PkcsObjectIdentifiers.IdPbeS2)).Should().Be(1 + keyEntries);
        CountOccurrences(pfx, OidContents(NistObjectIdentifiers.IdAes256Cbc)).Should().Be(1 + keyEntries);
        CountOccurrences(pfx, OidContents(PkcsObjectIdentifiers.IdHmacWithSha384)).Should().BeGreaterThanOrEqualTo(1 + keyEntries);
    }

    [Fact]
    public void Password_check_uses_sha384_and_many_rounds()
    {
        var mac = Pfx.GetInstance(Asn1Object.FromByteArray(RootPfx(KnownAlgorithms.MlDsa65))).MacData;
        mac.Mac.DigestAlgorithm.Algorithm.Should().Be(NistObjectIdentifiers.IdSha384);
        mac.IterationCount.IntValueExact.Should().Be(100_000);
    }

    /// <summary>Both keys used to be tied to the certificate, and .NET on Windows refused the file.</summary>
    [Theory]
    [InlineData(System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.EphemeralKeySet)]
    [InlineData(System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.DefaultKeySet)]
    public void Hybrid_pfx_opens_in_dotnet_with_its_rsa_key(System.Security.Cryptography.X509Certificates.X509KeyStorageFlags flags)
    {
        if (OperatingSystem.IsMacOS()) return;   // no ephemeral keys there
        using var cert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(
            RootPfx(KnownAlgorithms.Hybrid), "Pass", flags);
        using var rsa = System.Security.Cryptography.X509Certificates.RSACertificateExtensions.GetRSAPrivateKey(cert);
        using var pub = System.Security.Cryptography.X509Certificates.RSACertificateExtensions.GetRSAPublicKey(cert);
        var hash = System.Security.Cryptography.HashAlgorithmName.SHA384;
        var padding = System.Security.Cryptography.RSASignaturePadding.Pkcs1;
        pub!.VerifyData(new byte[] { 1 }, rsa!.SignData(new byte[] { 1 }, hash, padding), hash, padding).Should().BeTrue();
    }

    [Fact]
    public void Hybrid_pfx_from_an_earlier_version_still_loads_with_both_keys()
    {
        var signer = new HybridSigner(new RsaSigner(), new MlDsaSigner(KnownAlgorithms.MlDsa65));
        signer.GenerateKeyPair();
        var (cert, _) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "old-root", "Pass", signer, ServerIp: null, EmailAddress: null, Issuer: null));

        // The layout BouncyCastle writes: both keys carry the certificate and its key ID.
        var store = new Org.BouncyCastle.Pkcs.Pkcs12StoreBuilder().Build();
        var chain = new[] { new Org.BouncyCastle.Pkcs.X509CertificateEntry(Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(cert)) };
        store.SetKeyEntry("old-root", new Org.BouncyCastle.Pkcs.AsymmetricKeyEntry(signer.PrimarySigner.KeyPair.Private), chain);
        store.SetKeyEntry("old-root-alt", new Org.BouncyCastle.Pkcs.AsymmetricKeyEntry(signer.AltSigner.KeyPair.Private), chain);
        var path = System.IO.Path.GetTempFileName();
        using (var file = System.IO.File.Create(path))
            store.Save(file, "Pass".ToCharArray(), new Org.BouncyCastle.Security.SecureRandom());

        var loaded = (HybridSigner)Soverance.Certifactory.Common.LoadCaSigner(PfxExporter.LoadCertificate(path, "Pass"), path, "Pass");
        loaded.AltSigner.AlgorithmId.Should().Be(KnownAlgorithms.MlDsa65);

        var leafSigner = SignerFactory.Create(KnownAlgorithms.Hybrid);
        leafSigner.GenerateKeyPair();
        var leaf = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.Server, "x.example.com", "Pass", leafSigner, ServerIp: null, EmailAddress: null,
            Issuer: new IssuerInfo(cert, loaded)));
        HybridVerifier.VerifyAltSignature(leaf, cert).Should().BeTrue();
    }

    [Fact]
    public void Aes_pfx_still_loads_in_dotnet_and_bouncycastle()
    {
        var pfx = RootPfx(KnownAlgorithms.Rsa4096);

        var cert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(pfx, "Pass",
            System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.MachineKeySet
            | System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.Exportable);
        cert.HasPrivateKey.Should().BeTrue();
        cert.GetRSAPrivateKey().Should().NotBeNull();

        PfxExporter.ExtractKeyPair(pfx, "Pass").Private.Should().NotBeNull();
    }
}
