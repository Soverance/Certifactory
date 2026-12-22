// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Pq;

using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;

/// <summary>
/// Opens PKCS#12 files whose password isn't plain ASCII. A PFX uses its password twice: as
/// UTF-16 for the integrity check (MAC) and, with modern PBES2 encryption, as UTF-8 for the
/// encryption key. BouncyCastle takes one password for both and cuts each character to a
/// single byte for PBES2. Handing it the UTF-8 bytes as characters gets the encryption right,
/// once the MAC has been checked and redone to match.
/// </summary>
internal static class Pkcs12Password
{
    public static Pkcs12Store Load(byte[] pfx, string password)
    {
        if (IsAscii(password)) return LoadRaw(pfx, password.ToCharArray());

        try
        {
            var utf8 = Utf8AsChars(password);
            if (ChangeMacPassword(pfx, password.ToCharArray(), utf8) is { } standard)
                return LoadRaw(standard, utf8);
        }
        catch (Exception)
        {
            // Not PBES2 with UTF-8: try the password as BouncyCastle reads it, below.
        }

        // Older encryption uses UTF-16 throughout, and earlier Certifactory versions wrote
        // PBES2 with single-byte characters.
        try
        {
            return LoadRaw(pfx, password.ToCharArray());
        }
        catch (Exception ex) when (ex is not IOException)
        {
            throw new IOException("PKCS12 key store MAC invalid - wrong password or corrupted file.", ex);
        }
    }

    private static bool IsAscii(string password) => password.All(char.IsAscii);

    private static char[] Utf8AsChars(string password) =>
        Encoding.UTF8.GetBytes(password).Select(b => (char)b).ToArray();

    private static Pkcs12Store LoadRaw(byte[] pfx, char[] password)
    {
        var store = new Pkcs12StoreBuilder().Build();
        store.Load(new MemoryStream(pfx), password);
        return store;
    }

    /// <summary>The same PFX with its MAC made for another password; null if the current one is wrong.</summary>
    private static byte[]? ChangeMacPassword(byte[] encoded, char[] current, char[] next)
    {
        var pfx = Pfx.GetInstance(Asn1Object.FromByteArray(encoded));
        if (pfx.MacData is not { } mac) return encoded;

        var data = Asn1OctetString.GetInstance(pfx.AuthSafe.Content).GetOctets();
        var salt = mac.GetSalt();
        int iterations = mac.IterationCount.IntValueExact;
        var algorithm = mac.Mac.DigestAlgorithm;

        if (!CryptographicOperations.FixedTimeEquals(
                Mac(algorithm, salt, iterations, current, data), mac.Mac.Digest.GetOctets()))
            return null;

        var digest = new DigestInfo(algorithm, Mac(algorithm, salt, iterations, next, data));
        return new Pfx(pfx.AuthSafe, new MacData(digest, salt, iterations)).GetEncoded();
    }

    internal static byte[] Mac(AlgorithmIdentifier algorithm, byte[] salt, int iterations, char[] password, byte[] data)
    {
        var oid = algorithm.Algorithm;
        var parameters = PbeUtilities.GenerateCipherParameters(
            oid, password, PbeUtilities.GenerateAlgorithmParameters(oid, salt, iterations));
        var mac = (IMac)PbeUtilities.CreateEngine(oid);
        mac.Init(parameters);
        return MacUtilities.DoFinal(mac, data);
    }
}
