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
        CountOccurrences(pfx, OidContents(PkcsObjectIdentifiers.IdHmacWithSha256)).Should().BeGreaterThanOrEqualTo(1 + keyEntries);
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
