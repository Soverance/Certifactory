// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Pq;

using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

public enum CertificatePurpose { RootCa, Server, Smime, CodeSigning, IntermediateCa }

public sealed record CertificateSpec(
    CertificatePurpose Purpose,
    string CommonName,
    string Password,
    IPqSigner Signer,
    string? ServerIp,
    string? EmailAddress,
    IssuerInfo? Issuer,
    string? Organization = null,
    bool Authenticode = false,
    IReadOnlyList<string>? SubjectAltNames = null);   // server: extra DNS names / IP addresses

public sealed record IssuerInfo(
    X509Certificate2 Certificate,
    IPqSigner Signer);

public static class CertificateBuilder
{
    private static readonly SecureRandom Random = new();

    /// <summary>
    /// Builds an X.509 certificate per <paramref name="spec"/>. Returns the
    /// .NET <see cref="X509Certificate2"/> for inspection (subject, extensions,
    /// thumbprint, etc.) — used primarily by tests. The returned certificate has
    /// NO private key; CLI code that writes the PFX to disk must use
    /// <see cref="BuildCertificateWithPfx"/>, which exposes the BC-produced bytes.
    /// </summary>
    public static X509Certificate2 BuildCertificate(CertificateSpec spec)
    {
        var (cert, _) = BuildCertificateAndPfxInternal(spec);
        return cert;
    }

    /// <summary>
    /// Builds an X.509 certificate per <paramref name="spec"/> and returns
    /// both the <see cref="X509Certificate2"/> (public certificate only, for
    /// inspection — e.g. thumbprint) and the BC-produced PFX bytes, which hold the
    /// private key(s), for direct write to disk. Private keys are never imported
    /// into a .NET / OS key store.
    /// </summary>
    public static (X509Certificate2 Certificate, byte[] PfxBytes) BuildCertificateWithPfx(CertificateSpec spec)
    {
        return BuildCertificateAndPfxInternal(spec);
    }

    private static (X509Certificate2 Certificate, byte[] PfxBytes) BuildCertificateAndPfxInternal(CertificateSpec spec)
    {
        ValidateSpec(spec);

        Org.BouncyCastle.X509.X509Certificate bcCert =
            spec.Signer is HybridSigner h
                ? BuildHybrid(spec, h)
                : BuildSinglePass(spec);

        // For hybrid certs, persist BOTH the primary private key (matches the cert's
        // SPKI) AND the alt private key (under a "-alt" alias). Without persisting
        // the alt key, a reloaded hybrid CA could not sign more hybrid leaves.
        AsymmetricKeyParameter primaryKey;
        AsymmetricKeyParameter? altKey;
        if (spec.Signer is HybridSigner hs)
        {
            primaryKey = hs.PrimarySigner.KeyPair.Private;
            altKey = hs.AltSigner.KeyPair.Private;
        }
        else
        {
            primaryKey = spec.Signer.KeyPair.Private;
            altKey = null;
        }

        byte[] pfxBytes = PfxExporter.ToPfxBytes(
            bcCert, primaryKey, spec.CommonName, spec.Password, altKey, BundledChain(spec));
        // Public certificate only: the private key(s) live in pfxBytes and are never
        // imported into a .NET / OS key store (see PfxExporter.LoadCertificate).
        var cert = X509CertificateLoader.LoadCertificate(bcCert.GetEncoded());
        return (cert, pfxBytes);
    }

    /// <summary>
    /// Issuer certificates to bundle into the new PFX so a server can present the full
    /// chain: the issuing CA when it is an intermediate. Self-signed roots are never
    /// bundled — importing one is a trust decision the relying party makes on its own.
    /// </summary>
    private static IReadOnlyList<Org.BouncyCastle.X509.X509Certificate> BundledChain(CertificateSpec spec)
    {
        if (spec.Issuer is null) return Array.Empty<Org.BouncyCastle.X509.X509Certificate>();
        var issuer = DotNetUtilities.FromX509Certificate(spec.Issuer.Certificate);
        return issuer.SubjectDN.Equivalent(issuer.IssuerDN)
            ? Array.Empty<Org.BouncyCastle.X509.X509Certificate>()
            : new[] { issuer };
    }

    /// <summary>
    /// Expiry for a new cert: the purpose's validity period, but never past the issuer's
    /// own expiry (a cert that outlives its issuer fails validation once the issuer lapses).
    /// </summary>
    private static DateTime NotAfter(CertificateSpec spec)
    {
        var desired = DateTime.UtcNow.AddDays(GetValidityDays(spec.Purpose));
        if (spec.Issuer is null) return desired;
        var issuerNotAfter = spec.Issuer.Certificate.NotAfter.ToUniversalTime();
        return desired < issuerNotAfter ? desired : issuerNotAfter;
    }

    /// <summary>
    /// EKU set carried by Certifactory CAs (root and intermediate). Windows treats a CA's
    /// EKU extension as a constraint on every cert beneath it, so this must be a superset
    /// of every EKU a Certifactory leaf can carry — including MS Individual Code Signing,
    /// which `codesign --authenticode` puts on leaves.
    /// </summary>
    private static ExtendedKeyUsage CaExtendedKeyUsage() => new(new DerObjectIdentifier[]
    {
        KeyPurposeID.id_kp_serverAuth,
        KeyPurposeID.id_kp_clientAuth,
        KeyPurposeID.id_kp_codeSigning,
        KeyPurposeID.id_kp_emailProtection,
        new DerObjectIdentifier("1.3.6.1.4.1.311.10.3.12"),  // MS Document Signing (S/MIME leaves)
        new DerObjectIdentifier("1.3.6.1.4.1.311.2.1.21"),   // MS Individual Code Signing (Authenticode leaves)
    });

    private static AuthorityKeyIdentifier IssuerAki(IssuerInfo issuer) =>
        X509ExtensionUtilities.CreateAuthorityKeyIdentifier(
            SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(
                DotNetUtilities.FromX509Certificate(issuer.Certificate).GetPublicKey()));

    private static Org.BouncyCastle.X509.X509Certificate BuildSinglePass(CertificateSpec spec)
    {
        var gen = new X509V3CertificateGenerator();
        var subject = BuildSubject(spec);
        var issuer = spec.Issuer is null
            ? subject
            : DotNetUtilities.FromX509Certificate(spec.Issuer.Certificate).SubjectDN;

        gen.SetSerialNumber(new BigInteger(159, Random).Abs().Add(BigInteger.One));
        gen.SetSubjectDN(subject);
        gen.SetIssuerDN(issuer);
        gen.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        gen.SetNotAfter(NotAfter(spec));
        gen.SetPublicKey(spec.Signer.KeyPair.Public);

        foreach (var (oid, critical, value) in CollectExtensions(spec))
        {
            gen.AddExtension(oid, critical, value);
        }

        ISignatureFactory sigFactory = spec.Issuer is null
            ? spec.Signer.CreateSignatureFactory()
            : spec.Issuer.Signer.CreateSignatureFactory();

        return gen.Generate(sigFactory);
    }

    private static Org.BouncyCastle.X509.X509Certificate BuildHybrid(
        CertificateSpec spec, HybridSigner subjectHybridSigner)
    {
        var subject = BuildSubject(spec);
        var issuer = spec.Issuer is null
            ? subject
            : DotNetUtilities.FromX509Certificate(spec.Issuer.Certificate).SubjectDN;
        var serial = new BigInteger(159, Random).Abs().Add(BigInteger.One);

        // Determine the issuer's hybrid signer:
        //  - self-signed root CA: subject IS the issuer
        //  - leaf or intermediate: must be issued by a hybrid CA (so we have an alt signer too)
        HybridSigner issuerHybridSigner;
        if (spec.Issuer is null)
        {
            issuerHybridSigner = subjectHybridSigner;
        }
        else if (spec.Issuer.Signer is HybridSigner h)
        {
            issuerHybridSigner = h;
        }
        else
        {
            throw HybridIssuerRequired();
        }

        var exts = CollectExtensions(spec);

        return HybridCertificateBuilder.Build(
            subjectPrimarySigner: subjectHybridSigner.PrimarySigner,
            subjectAltSigner: subjectHybridSigner.AltSigner,
            issuerPrimarySigner: issuerHybridSigner.PrimarySigner,
            issuerAltSigner: issuerHybridSigner.AltSigner,
            subject: subject,
            issuer: issuer,
            serial: serial,
            notBefore: DateTime.UtcNow.AddDays(-1),
            notAfter: NotAfter(spec),
            normalExtensions: exts);
    }

    /// <summary>
    /// Returns the per-purpose extension list as (oid, critical, value) tuples.
    /// Both BuildSinglePass and BuildHybrid consume this — keep it the only
    /// source of cert-extension truth.
    /// </summary>
    private static List<(DerObjectIdentifier oid, bool critical, Asn1Encodable value)>
        CollectExtensions(CertificateSpec spec)
    {
        // For hybrid, the cert's standard SubjectKeyIdentifier and SPKI use
        // the PRIMARY public key (the alt key lives in subjectAltPublicKeyInfo).
        var pubKey = spec.Signer is HybridSigner hs
            ? hs.PrimarySigner.KeyPair.Public
            : spec.Signer.KeyPair.Public;
        var subjectSpki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pubKey);

        // Encryption usages are only for keys that can encrypt. RFC 9881 section 5 (ML-DSA)
        // and RFC 9909 section 6 (SLH-DSA) forbid them on signature-only keys.
        // An EC key receives encrypted mail through key agreement; TLS needs only its signature.
        int encipherment = pubKey switch
        {
            RsaKeyParameters => KeyUsage.KeyEncipherment | KeyUsage.DataEncipherment,
            ECPublicKeyParameters when spec.Purpose == CertificatePurpose.Smime => KeyUsage.KeyAgreement,
            _ => 0
        };

        var list = new List<(DerObjectIdentifier, bool, Asn1Encodable)>();

        switch (spec.Purpose)
        {
            case CertificatePurpose.RootCa:
                list.Add((X509Extensions.BasicConstraints, true,
                    new BasicConstraints(cA: true)));
                list.Add((X509Extensions.KeyUsage, true,
                    new KeyUsage(KeyUsage.KeyCertSign | KeyUsage.CrlSign)));
                list.Add((X509Extensions.SubjectKeyIdentifier, false,
                    X509ExtensionUtilities.CreateSubjectKeyIdentifier(subjectSpki)));
                list.Add((X509Extensions.ExtendedKeyUsage, false, CaExtendedKeyUsage()));
                break;

            case CertificatePurpose.IntermediateCa:
                // pathLenConstraint 0: may issue end-entity certs only (two-tier hierarchy).
                list.Add((X509Extensions.BasicConstraints, true,
                    new BasicConstraints(0)));
                list.Add((X509Extensions.KeyUsage, true,
                    new KeyUsage(KeyUsage.KeyCertSign | KeyUsage.CrlSign)));
                list.Add((X509Extensions.SubjectKeyIdentifier, false,
                    X509ExtensionUtilities.CreateSubjectKeyIdentifier(subjectSpki)));
                list.Add((X509Extensions.AuthorityKeyIdentifier, false, IssuerAki(spec.Issuer!)));
                // Same EKU set as the root, so the intermediate constrains its leaves exactly as the root does.
                list.Add((X509Extensions.ExtendedKeyUsage, false, CaExtendedKeyUsage()));
                break;

            case CertificatePurpose.Server:
                list.Add((X509Extensions.BasicConstraints, true,
                    new BasicConstraints(cA: false)));
                list.Add((X509Extensions.KeyUsage, true,
                    new KeyUsage(KeyUsage.DigitalSignature | encipherment)));
                list.Add((X509Extensions.ExtendedKeyUsage, false,
                    new ExtendedKeyUsage(KeyPurposeID.id_kp_serverAuth, KeyPurposeID.id_kp_clientAuth)));
                list.Add((X509Extensions.SubjectKeyIdentifier, false,
                    X509ExtensionUtilities.CreateSubjectKeyIdentifier(subjectSpki)));
                if (spec.Issuer is not null)
                {
                    var issuerSpki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(
                        DotNetUtilities.FromX509Certificate(spec.Issuer.Certificate).GetPublicKey());
                    list.Add((X509Extensions.AuthorityKeyIdentifier, false,
                        X509ExtensionUtilities.CreateAuthorityKeyIdentifier(issuerSpki)));
                }
                list.Add((X509Extensions.SubjectAlternativeName, false,
                    SubjectNames.ServerSan(spec.CommonName, spec.ServerIp, spec.SubjectAltNames)));
                break;

            case CertificatePurpose.Smime:
                list.Add((X509Extensions.BasicConstraints, true,
                    new BasicConstraints(cA: false)));
                list.Add((X509Extensions.KeyUsage, true,
                    new KeyUsage(KeyUsage.NonRepudiation | KeyUsage.DigitalSignature | encipherment)));
                list.Add((X509Extensions.ExtendedKeyUsage, false,
                    new ExtendedKeyUsage(new DerObjectIdentifier[]
                    {
                        KeyPurposeID.id_kp_emailProtection,
                        new DerObjectIdentifier("1.3.6.1.4.1.311.10.3.12")
                    })));
                list.Add((X509Extensions.SubjectKeyIdentifier, false,
                    X509ExtensionUtilities.CreateSubjectKeyIdentifier(subjectSpki)));
                if (spec.Issuer is not null)
                {
                    var issuerSpki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(
                        DotNetUtilities.FromX509Certificate(spec.Issuer.Certificate).GetPublicKey());
                    list.Add((X509Extensions.AuthorityKeyIdentifier, false,
                        X509ExtensionUtilities.CreateAuthorityKeyIdentifier(issuerSpki)));
                }
                list.Add((X509Extensions.SubjectAlternativeName, false,
                    new GeneralNames(new[]
                    {
                        new GeneralName(GeneralName.Rfc822Name, spec.EmailAddress)
                    })));
                break;

            case CertificatePurpose.CodeSigning:
                list.Add((X509Extensions.BasicConstraints, true,
                    new BasicConstraints(cA: false)));
                list.Add((X509Extensions.KeyUsage, true,
                    new KeyUsage(KeyUsage.DigitalSignature)));
                var codeSignEkus = new List<DerObjectIdentifier> { KeyPurposeID.id_kp_codeSigning };
                if (spec.Authenticode)
                {
                    codeSignEkus.Add(new DerObjectIdentifier("1.3.6.1.4.1.311.2.1.21"));  // MS Individual Code Signing
                    // NOTE: deliberately NOT adding "1.3.6.1.4.1.311.10.3.13" (MS Lifetime
                    // Signing) — it tells Authenticode to treat the signature as expired
                    // once the cert expires, which contradicts the timestamping model.
                }
                list.Add((X509Extensions.ExtendedKeyUsage, false,
                    new ExtendedKeyUsage(codeSignEkus.ToArray())));
                list.Add((X509Extensions.SubjectKeyIdentifier, false,
                    X509ExtensionUtilities.CreateSubjectKeyIdentifier(subjectSpki)));
                if (spec.Issuer is not null)
                {
                    var issuerSpki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(
                        DotNetUtilities.FromX509Certificate(spec.Issuer.Certificate).GetPublicKey());
                    list.Add((X509Extensions.AuthorityKeyIdentifier, false,
                        X509ExtensionUtilities.CreateAuthorityKeyIdentifier(issuerSpki)));
                }
                break;
        }

        return list;
    }

    private static X509Name BuildSubject(CertificateSpec spec) => spec.Purpose switch
    {
        CertificatePurpose.RootCa or CertificatePurpose.IntermediateCa or CertificatePurpose.Server =>
            SubjectNames.Build((X509Name.CN, spec.CommonName)),
        CertificatePurpose.Smime => string.IsNullOrEmpty(spec.Organization)
            ? SubjectNames.Build((X509Name.CN, spec.CommonName))
            : SubjectNames.Build((X509Name.CN, spec.CommonName), (X509Name.O, spec.Organization)),
        CertificatePurpose.CodeSigning => string.IsNullOrEmpty(spec.Organization)
            ? SubjectNames.Build(
                (X509Name.CN, spec.CommonName), (X509Name.C, "US"), (X509Name.ST, "Georgia"),
                (X509Name.L, "Atlanta"), (X509Name.O, "Soverance Studios"), (X509Name.OU, "Information"))
            : SubjectNames.Build((X509Name.CN, spec.CommonName), (X509Name.O, spec.Organization)),
        _ => throw new ArgumentOutOfRangeException(nameof(spec))
    };

    private static int GetValidityDays(CertificatePurpose purpose) => purpose switch
    {
        CertificatePurpose.RootCa => 7300,  // 20 years
        CertificatePurpose.IntermediateCa => 3650,  // 10 years (clamped to the root's expiry)
        CertificatePurpose.Server => 396,   // iOS limit
        CertificatePurpose.Smime  => 3650,  // 10 years
        CertificatePurpose.CodeSigning => 1095, // 3 years
        _ => 365
    };

    private static void ValidateSpec(CertificateSpec spec)
    {
        if (spec.Purpose == CertificatePurpose.Smime && string.IsNullOrEmpty(spec.EmailAddress))
        {
            throw new ArgumentException(
                "S/MIME certificates require an email address.", nameof(spec));
        }

        if (spec.Purpose == CertificatePurpose.IntermediateCa && spec.Issuer is null)
            throw new ArgumentException(
                "Intermediate CA certificates require an issuing CA.", nameof(spec));

        if (spec.Issuer is not null)
        {
            ValidateIssuer(spec.Purpose, spec.Issuer, spec.Signer is HybridSigner);

            // Issuer = subject marks a certificate as self-signed: chain building would stop at it.
            if (BuildSubject(spec).Equivalent(DotNetUtilities.FromX509Certificate(spec.Issuer.Certificate).SubjectDN))
                throw new ArgumentException(
                    $"The certificate can't have the same name as its issuer, '{spec.Issuer.Certificate.Subject}'.", nameof(spec));
        }
    }

    /// <summary>
    /// Throws unless <paramref name="issuer"/> may sign this kind of certificate. Public so
    /// commands can refuse a wrong issuer before generating a key.
    /// </summary>
    public static void ValidateIssuer(CertificatePurpose purpose, IssuerInfo issuer, bool hybridSubject)
    {
        var name = issuer.Certificate.Subject;
        var constraints = issuer.Certificate.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault();
        if (constraints is null || !constraints.CertificateAuthority)
            throw new ArgumentException($"Issuer '{name}' is not a CA certificate.", nameof(issuer));

        var now = DateTime.UtcNow;
        if (issuer.Certificate.NotAfter.ToUniversalTime() <= now)
            throw new ArgumentException(
                $"Issuer '{name}' expired on {issuer.Certificate.NotAfter.ToUniversalTime():yyyy-MM-dd}.", nameof(issuer));
        if (issuer.Certificate.NotBefore.ToUniversalTime() > now)
            throw new ArgumentException(
                $"Issuer '{name}' is not valid until {issuer.Certificate.NotBefore.ToUniversalTime():yyyy-MM-dd}.", nameof(issuer));

        var usage = issuer.Certificate.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault();
        if (usage is not null && !usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
            throw new ArgumentException(
                $"Issuer '{name}' may not sign certificates (its key usage lacks keyCertSign).", nameof(issuer));

        if (purpose == CertificatePurpose.IntermediateCa
            && constraints.HasPathLengthConstraint && constraints.PathLengthConstraint == 0)
            throw new ArgumentException(
                $"Issuer '{name}' has path length 0 and cannot issue another CA. " +
                "Certifactory supports two-tier hierarchies: issue intermediates from a root CA.", nameof(issuer));

        if (hybridSubject && issuer.Signer is not HybridSigner)
            throw HybridIssuerRequired();
    }

    private static InvalidOperationException HybridIssuerRequired() => new(
        "Hybrid certificates require a hybrid issuer CA. " +
        "Issue this certificate from a CA that was generated with --algorithm hybrid.");
}
