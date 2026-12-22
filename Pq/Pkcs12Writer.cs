// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Pq;

using System.Text;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using BcX509 = Org.BouncyCastle.X509.X509Certificate;

/// <summary>
/// Writes PKCS#12 (PFX) files. BouncyCastle's own writer can't do three things needed here:
/// it always protects the file with a SHA-1 MAC over 1,024 rounds, which makes guessing the
/// password cheap; it ties every private key to the certificate, so Windows picks the wrong one
/// of a hybrid certificate's two keys and .NET can't open the file; and it handles only ASCII
/// passwords (see <see cref="Pkcs12Password"/>).
/// </summary>
public static class Pkcs12Writer
{
    /// <summary>
    /// PBKDF2 / MAC rounds. .NET refuses files above 300,000 per key, or 1,000,000 in all;
    /// a hybrid PFX needs four.
    /// </summary>
    public const int Iterations = 100_000;

    // SHA-384 throughout, as NSA's CNSA suites call for.
    private static readonly DerObjectIdentifier Prf = PkcsObjectIdentifiers.IdHmacWithSha384;

    private static DerObjectIdentifier MacDigest(string password) =>
        DotNetSplits(password, 128) && !DotNetSplits(password, 64)
            ? NistObjectIdentifiers.IdSha256 : NistObjectIdentifiers.IdSha384;

    /// <summary>
    /// The MAC repeats the password, with a zero after it, to fill whole hash blocks. .NET gets
    /// that wrong if the last copy ends between the two halves of a character outside Unicode's
    /// basic plane, such as an emoji, and then rejects the password, whoever made the file.
    /// </summary>
    private static bool DotNetSplits(string password, int blockBytes)
    {
        int length = password.Length + 1, block = blockBytes / 2;
        int cut = (length + block - 1) / block * block % length;
        return cut > 0 && cut < password.Length
            && char.IsHighSurrogate(password[cut - 1]) && char.IsLowSurrogate(password[cut]);
    }

    /// <summary>True if .NET on Windows can't open a PFX with this password: it re-encodes the
    /// file with SHA-1, which has the same block size as SHA-256.</summary>
    public static bool WindowsRejects(string password) => DotNetSplits(password, 64);

    // localKeyID values: any distinct bytes will do. The certificate carries the first, which
    // is what marks the primary key, and not the alt key, as its own.
    private static readonly byte[] PrimaryId = { 1, 0, 0, 0 };
    private static readonly byte[] AltId = { 2, 0, 0, 0 };

    public static byte[] Write(
        BcX509 certificate, AsymmetricKeyParameter privateKey, AsymmetricKeyParameter? altPrivateKey,
        string name, string password, IEnumerable<BcX509> issuers, SecureRandom random)
    {
        // PBES2 takes the password as UTF-8 and the MAC takes it as UTF-16. BouncyCastle cuts
        // each character to one byte for PBES2, so it gets the UTF-8 bytes as characters.
        var encryptionPassword = Encoding.UTF8.GetBytes(password).Select(b => (char)b).ToArray();

        SafeBag KeyBag(AsymmetricKeyParameter key, string alias, byte[] id) => new(
            PkcsObjectIdentifiers.Pkcs8ShroudedKeyBag,
            EncryptedPrivateKeyInfoFactory.CreateEncryptedPrivateKeyInfo(
                NistObjectIdentifiers.IdAes256Cbc, Prf, encryptionPassword, NewSalt(random), Iterations, random, key),
            Attributes(alias, id));

        static SafeBag CertificateBag(BcX509 cert, Asn1Set? attributes) => new(
            PkcsObjectIdentifiers.CertBag,
            new CertBag(PkcsObjectIdentifiers.X509Certificate, new DerOctetString(cert.GetEncoded())),
            attributes);

        var keys = new Asn1EncodableVector(KeyBag(privateKey, name, PrimaryId));
        if (altPrivateKey is not null) keys.Add(KeyBag(altPrivateKey, name + "-alt", AltId));

        var certificates = new Asn1EncodableVector(CertificateBag(certificate, Attributes(name, PrimaryId)));
        foreach (var issuer in issuers) certificates.Add(CertificateBag(issuer, null));

        var contents = new DerSequence(
            new ContentInfo(PkcsObjectIdentifiers.Data, new DerOctetString(new DerSequence(keys).GetDerEncoded())),
            Encrypt(new DerSequence(certificates).GetDerEncoded(), encryptionPassword, random)).GetDerEncoded();

        var macSalt = NewSalt(random);
        var algorithm = new AlgorithmIdentifier(MacDigest(password), DerNull.Instance);
        var mac = Pkcs12Password.Mac(algorithm, macSalt, Iterations, password.ToCharArray(), contents);
        return new Pfx(
            new ContentInfo(PkcsObjectIdentifiers.Data, new DerOctetString(contents)),
            new MacData(new DigestInfo(algorithm, mac), macSalt, Iterations)).GetDerEncoded();
    }

    private static ContentInfo Encrypt(byte[] data, char[] password, SecureRandom random)
    {
        var algorithm = new AlgorithmIdentifier(PkcsObjectIdentifiers.IdPbeS2,
            PbeUtilities.GenerateAlgorithmParameters(NistObjectIdentifiers.IdAes256Cbc, Prf, NewSalt(random), Iterations, random));
        var cipher = (IBufferedCipher)PbeUtilities.CreateEngine(algorithm);
        cipher.Init(true, PbeUtilities.GenerateCipherParameters(algorithm, password));
        return new ContentInfo(PkcsObjectIdentifiers.EncryptedData,
            new EncryptedData(PkcsObjectIdentifiers.Data, algorithm, new DerOctetString(cipher.DoFinal(data))));
    }

    private static DerSet Attributes(string name, byte[] id) => DerSet.FromVector(new Asn1EncodableVector(
        new DerSequence(PkcsObjectIdentifiers.Pkcs9AtFriendlyName, new DerSet(new DerBmpString(name))),
        new DerSequence(PkcsObjectIdentifiers.Pkcs9AtLocalKeyID, new DerSet(new DerOctetString(id)))));

    private static byte[] NewSalt(SecureRandom random) => SecureRandom.GetNextBytes(random, 16);
}
