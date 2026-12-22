// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan;

using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Soverance.Certifactory.Pq;
using BcX509 = Org.BouncyCastle.X509.X509Certificate;

/// <summary>
/// Turns a BouncyCastle certificate into a <see cref="DiscoveredCertificate"/>.
/// BouncyCastle is used (not X509Certificate2) so PQC certs parse reliably —
/// subject/issuer/validity/OIDs/SPKI are all available without .NET needing to
/// understand the key algorithm.
/// </summary>
public static class CertificateInspector
{
    /// <summary>
    /// Inspects a certificate that may be malformed: null, with the reason, when it can't be
    /// described at all. One odd certificate must never end a scan.
    /// </summary>
    public static DiscoveredCertificate? TryInspect(
        BcX509 cert, string sourceDescription, bool? hasPrivateKey, out string? error)
    {
        try
        {
            error = null;
            return Inspect(cert, sourceDescription, hasPrivateKey);
        }
        catch (Exception ex)
        {
            error = ex.Message.Split('\n')[0].TrimEnd();
            return null;
        }
    }

    // An extension that doesn't parse counts as absent: the rest of the certificate is
    // still worth reporting.
    private static T? Optional<T>(Func<T?> read) where T : class
    {
        try { return read(); }
        catch { return null; }
    }

    public static DiscoveredCertificate Inspect(BcX509 cert, string sourceDescription, bool? hasPrivateKey)
    {
        var spki = cert.CertificateStructure.SubjectPublicKeyInfo;
        var subjectKeyAlgOid = spki.Algorithm.Algorithm.Id;

        int? keyBits = null;
        try
        {
            if (PublicKeyFactory.CreateKey(spki) is RsaKeyParameters rsa)
                keyBits = rsa.Modulus.BitLength;
        }
        catch
        {
            // PQC / unusual keys: leave size null and rely on the algorithm's
            // parameterSetIdentifier for sizing.
        }

        var sha256 = Convert.ToHexString(SHA256.HashData(cert.GetEncoded())).ToLowerInvariant();

        string? altKeyAlgOid = Optional(() =>
            cert.GetExtensionValue(HybridExtensions.SubjectAltPublicKeyInfoOid) is { } value
                ? SubjectPublicKeyInfo.GetInstance(Asn1Object.FromByteArray(value.GetOctets())).Algorithm.Algorithm.Id
                : null);
        bool isHybrid = altKeyAlgOid is not null;
        string? altSigAlgOid = !isHybrid ? null : Optional(() =>
            cert.GetExtensionValue(HybridExtensions.AltSignatureAlgorithmOid) is { } value
                ? AlgorithmIdentifier.GetInstance(Asn1Object.FromByteArray(value.GetOctets())).Algorithm.Id
                : null);

        // KeyUsage bit array (BouncyCastle order: 0=digitalSignature, 1=nonRepudiation,
        // 2=keyEncipherment, 3=dataEncipherment, 4=keyAgreement, 5=keyCertSign,
        // 6=cRLSign, 7=encipherOnly, 8=decipherOnly), or null when the extension is absent.
        bool[]? keyUsages = Optional(cert.GetKeyUsage);

        // GetBasicConstraints() returns -1 when the cert is not a CA; any other value
        // (path length, or int.MaxValue for a CA with no path constraint) means CA.
        bool isCa = Optional(() => cert.GetBasicConstraints() != -1 ? "ca" : null) is not null;

        return new DiscoveredCertificate(
            SubjectName: cert.SubjectDN.ToString(),
            IssuerName: cert.IssuerDN.ToString(),
            NotBefore: cert.NotBefore,
            NotAfter: cert.NotAfter,
            Sha256Thumbprint: sha256,
            SignatureAlgorithmOid: cert.SigAlgOid,
            SubjectKeyAlgorithmOid: subjectKeyAlgOid,
            SubjectKeySizeBits: keyBits,
            IsHybrid: isHybrid,
            AltSignatureAlgorithmOid: altSigAlgOid,
            AltKeyAlgorithmOid: altKeyAlgOid,
            SourceDescription: sourceDescription,
            KeyUsages: keyUsages,
            IsCertificateAuthority: isCa,
            HasPrivateKey: hasPrivateKey,
            Purpose: isCa ? null : PurposeOf(cert),
            SubjectKeyCurve: Optional(() => CurveOf(spki.Algorithm)),
            PssHash: Optional(() => PssHashOf(cert)));
    }

    private static string? CurveOf(AlgorithmIdentifier key)
    {
        if (!X9ObjectIdentifiers.IdECPublicKey.Equals(key.Algorithm)) return null;
        if (key.Parameters is not DerObjectIdentifier curve) return "custom parameters";
        if (SecObjectIdentifiers.SecP256r1.Equals(curve)) return "P-256";
        if (SecObjectIdentifiers.SecP384r1.Equals(curve)) return "P-384";
        if (SecObjectIdentifiers.SecP521r1.Equals(curve)) return "P-521";
        return ECNamedCurveTable.GetName(curve) ?? curve.Id;
    }

    private static string? PssHashOf(BcX509 cert)
    {
        var signature = cert.CertificateStructure.SignatureAlgorithm;
        if (!PkcsObjectIdentifiers.IdRsassaPss.Equals(signature.Algorithm)) return null;
        // Absent parameters mean the defaults, which are SHA-1.
        var hash = signature.Parameters is null
            ? RsassaPssParameters.DefaultHashAlgorithm
            : RsassaPssParameters.GetInstance(signature.Parameters).HashAlgorithm;
        return DigestUtilities.GetAlgorithmName(hash.Algorithm);
    }

    private static string? PurposeOf(BcX509 cert)
    {
        var usages = Optional(cert.GetExtendedKeyUsage);
        if (usages is null) return null;
        bool Has(KeyPurposeID id) => usages.Any(u => u.Id == id.Id);
        return Has(KeyPurposeID.id_kp_serverAuth)      ? "server"
             : Has(KeyPurposeID.id_kp_codeSigning)     ? "code-signing"
             : Has(KeyPurposeID.id_kp_emailProtection) ? "email"
             : null;
    }
}
