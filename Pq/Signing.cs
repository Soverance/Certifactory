// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Pq;

using System.Collections.Immutable;
using System.Linq;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

public sealed class RsaSigner : IPqSigner
{
    private const string AlreadyInitializedMessage =
        "GenerateKeyPair/LoadKeyPair must be called exactly once per instance.";

    private readonly SecureRandom _random = new();
    private AsymmetricCipherKeyPair? _keyPair;

    public string AlgorithmId => KnownAlgorithms.Rsa4096;

    public AsymmetricCipherKeyPair KeyPair
        => _keyPair ?? throw new InvalidOperationException(
            "Call GenerateKeyPair or LoadKeyPair before accessing KeyPair.");

    public void GenerateKeyPair()
    {
        if (_keyPair is not null)
            throw new InvalidOperationException(AlreadyInitializedMessage);

        var gen = new RsaKeyPairGenerator();
        gen.Init(new RsaKeyGenerationParameters(
            BigInteger.ValueOf(0x10001), _random, 4096, 100));
        _keyPair = gen.GenerateKeyPair();
    }

    public void LoadKeyPair(AsymmetricCipherKeyPair keyPair)
    {
        if (_keyPair is not null)
            throw new InvalidOperationException(AlreadyInitializedMessage);

        _keyPair = keyPair;
    }

    public ISignatureFactory CreateSignatureFactory()
        => new Asn1SignatureFactory("SHA384WITHRSA", KeyPair.Private, _random);   // SHA-384: CNSA 1.0
}

/// <summary>
/// ECDSA on P-384 with SHA-384: the elliptic-curve signature NSA's CNSA 1.0 suite approves
/// until post-quantum algorithms are available. Classical, so not quantum-safe.
/// </summary>
public sealed class EcdsaP384Signer : IPqSigner
{
    private const string AlreadyInitializedMessage =
        "GenerateKeyPair/LoadKeyPair must be called exactly once per instance.";

    private readonly SecureRandom _random = new();
    private AsymmetricCipherKeyPair? _keyPair;

    public string AlgorithmId => KnownAlgorithms.EcdsaP384;

    public AsymmetricCipherKeyPair KeyPair
        => _keyPair ?? throw new InvalidOperationException(
            "Call GenerateKeyPair or LoadKeyPair before accessing KeyPair.");

    public void GenerateKeyPair()
    {
        if (_keyPair is not null)
            throw new InvalidOperationException(AlreadyInitializedMessage);

        var gen = new ECKeyPairGenerator();
        gen.Init(new ECKeyGenerationParameters(SecObjectIdentifiers.SecP384r1, _random));
        _keyPair = gen.GenerateKeyPair();
    }

    public void LoadKeyPair(AsymmetricCipherKeyPair keyPair)
    {
        if (_keyPair is not null)
            throw new InvalidOperationException(AlreadyInitializedMessage);

        _keyPair = keyPair;
    }

    public ISignatureFactory CreateSignatureFactory()
        => new Asn1SignatureFactory("SHA384WITHECDSA", KeyPair.Private, _random);
}

/// <summary>
/// FIPS 204 ML-DSA signer for one parameter set: ML-DSA-87 (NIST category 5, the
/// highest, and the only one in NSA's CNSA 2.0 suite) or ML-DSA-65 (category 3).
/// ML-DSA-87 costs ~1.3 KB more per signature (4,627 vs 3,309 bytes) and ~0.6 KB
/// more per public key (2,592 vs 1,952 bytes).
/// </summary>
public sealed class MlDsaSigner : IPqSigner
{
    private const string AlreadyInitializedMessage =
        "GenerateKeyPair/LoadKeyPair must be called exactly once per instance.";

    private readonly SecureRandom _random = new();
    private readonly MLDsaParameters _parameters;
    private readonly string _bcSignatureName;
    private AsymmetricCipherKeyPair? _keyPair;

    public MlDsaSigner(string algorithmId)
    {
        (_parameters, _bcSignatureName) = algorithmId switch
        {
            KnownAlgorithms.MlDsa65 => (MLDsaParameters.ml_dsa_65, "ML-DSA-65"),
            KnownAlgorithms.MlDsa87 => (MLDsaParameters.ml_dsa_87, "ML-DSA-87"),
            _ => throw new ArgumentException(
                $"Not an ML-DSA parameter set: '{algorithmId}'.", nameof(algorithmId))
        };
        AlgorithmId = algorithmId;
    }

    public string AlgorithmId { get; }

    public AsymmetricCipherKeyPair KeyPair
        => _keyPair ?? throw new InvalidOperationException(
            "Call GenerateKeyPair or LoadKeyPair before accessing KeyPair.");

    public void GenerateKeyPair()
    {
        if (_keyPair is not null)
            throw new InvalidOperationException(AlreadyInitializedMessage);

        var gen = new MLDsaKeyPairGenerator();
        gen.Init(new MLDsaKeyGenerationParameters(_random, _parameters));
        _keyPair = gen.GenerateKeyPair();
    }

    public void LoadKeyPair(AsymmetricCipherKeyPair keyPair)
    {
        if (_keyPair is not null)
            throw new InvalidOperationException(AlreadyInitializedMessage);

        _keyPair = keyPair;
    }

    public ISignatureFactory CreateSignatureFactory()
    {
        // BC 2.6.2 SignerUtilities recognizes the FIPS 204 names "ML-DSA-65" /
        // "ML-DSA-87" and dispatches to MLDsaSigner internally. The factory's
        // AlgorithmDetails resolves to OID 2.16.840.1.101.3.4.3.18 (65) or .19 (87)
        // in the cert's TBS.signature field.
        //
        // Note: ML-DSA in BC defaults to randomized (hedged) mode per FIPS 204.
        // Tests must verify by signature validation, not signature byte equality.
        return new Asn1SignatureFactory(_bcSignatureName, KeyPair.Private, _random);
    }
}

/// <summary>
/// FIPS 205 SLH-DSA-SHA2-256s signer. Hash-based signature scheme with
/// conservative security assumptions (no number-theoretic hardness — security
/// reduces to SHA-2 collision resistance).
///
/// Trade-offs: slow keygen (~1-3s) and slow signing (~100ms-1s), and large
/// signatures: 29,792 bytes (FIPS 205 Table 2), vs 49,856 for SHA2-256f and
/// 7,856 for SHA2-128s. Conservative choice where signatures are rare and the
/// size is tolerable — every cert this key signs carries one.
/// </summary>
public sealed class SlhDsaSigner : IPqSigner
{
    private const string AlreadyInitializedMessage =
        "GenerateKeyPair/LoadKeyPair must be called exactly once per instance.";

    private readonly SecureRandom _random = new();
    private AsymmetricCipherKeyPair? _keyPair;

    public string AlgorithmId => KnownAlgorithms.SlhDsa256s;

    public AsymmetricCipherKeyPair KeyPair
        => _keyPair ?? throw new InvalidOperationException(
            "Call GenerateKeyPair or LoadKeyPair before accessing KeyPair.");

    public void GenerateKeyPair()
    {
        if (_keyPair is not null)
            throw new InvalidOperationException(AlreadyInitializedMessage);

        var gen = new SlhDsaKeyPairGenerator();
        gen.Init(new SlhDsaKeyGenerationParameters(_random, SlhDsaParameters.slh_dsa_sha2_256s));
        _keyPair = gen.GenerateKeyPair();
    }

    public void LoadKeyPair(AsymmetricCipherKeyPair keyPair)
    {
        if (_keyPair is not null)
            throw new InvalidOperationException(AlreadyInitializedMessage);

        _keyPair = keyPair;
    }

    public ISignatureFactory CreateSignatureFactory()
    {
        // BC 2.6.2 SignerUtilities recognizes the FIPS 205 name "SLH-DSA-SHA2-256S"
        // and dispatches to SlhDsaSigner internally. The factory's AlgorithmDetails
        // resolves to OID 2.16.840.1.101.3.4.3.24 (id-slh-dsa-sha2-256s per the NIST
        // CSOR registry — note the 256s variant lives at .24, not .20 which is the
        // 128s variant) in the cert's TBS.signature field.
        return new Asn1SignatureFactory("SLH-DSA-SHA2-256S", KeyPair.Private, _random);
    }
}

/// <summary>
/// Composes a classical primary signer with a post-quantum alt signer to
/// produce hybrid certs (X.509:2019 alt-sig extensions). The cert's standard
/// SubjectPublicKeyInfo carries the primary key; the alt key + alt sig live
/// in non-critical extensions per HybridExtensions.
///
/// Backward-compatible: legacy verifiers see a normal classical cert and
/// ignore the unknown extensions; PQ-aware verifiers can validate the alt
/// chain. The actual two-pass TBS signing happens in Task 6.3's
/// CertificateBuilder hybrid path — HybridSigner just holds both signers.
/// </summary>
public sealed class HybridSigner : IPqSigner
{
    public IPqSigner PrimarySigner { get; }
    public IPqSigner AltSigner { get; }

    public HybridSigner(IPqSigner primary, IPqSigner alt)
    {
        ArgumentNullException.ThrowIfNull(primary);
        ArgumentNullException.ThrowIfNull(alt);
        PrimarySigner = primary;
        AltSigner = alt;
    }

    public string AlgorithmId => KnownAlgorithms.Hybrid;

    /// <summary>
    /// Returns the PRIMARY signer's keypair so the cert's standard
    /// SubjectPublicKeyInfo field carries the classical key. The alt key
    /// is exposed via <see cref="AltSigner"/> and emitted into the cert's
    /// subjectAltPublicKeyInfo extension by the cert builder.
    /// </summary>
    public AsymmetricCipherKeyPair KeyPair => PrimarySigner.KeyPair;

    /// <summary>
    /// Initializes both inner signers. Each inner signer enforces the
    /// "GenerateKeyPair/LoadKeyPair must be called exactly once" contract,
    /// so calling this twice cascades to InvalidOperationException from
    /// the first inner signer.
    /// </summary>
    public void GenerateKeyPair()
    {
        PrimarySigner.GenerateKeyPair();
        AltSigner.GenerateKeyPair();
    }

    public void LoadKeyPair(AsymmetricCipherKeyPair keyPair)
        => throw new NotSupportedException(
            "HybridSigner requires loading both primary and alt key pairs separately " +
            "via PrimarySigner.LoadKeyPair and AltSigner.LoadKeyPair.");

    /// <summary>
    /// Returns the primary signer's signature factory. The cert's primary
    /// signature is computed via this factory; the alt signature is computed
    /// separately via AltSigner.CreateSignatureFactory in the cert builder's
    /// hybrid path (Task 6.3).
    /// </summary>
    public ISignatureFactory CreateSignatureFactory() => PrimarySigner.CreateSignatureFactory();
}

public static class SignerFactory
{
    private static readonly ImmutableArray<string> _supported =
        ImmutableArray.Create(KnownAlgorithms.Hybrid, KnownAlgorithms.MlDsa87, KnownAlgorithms.MlDsa65,
            KnownAlgorithms.SlhDsa256s, KnownAlgorithms.Rsa4096, KnownAlgorithms.EcdsaP384);

    public static IPqSigner Create(string algorithmId)
    {
        ArgumentNullException.ThrowIfNull(algorithmId);

        return algorithmId switch
        {
            KnownAlgorithms.Rsa4096 => new RsaSigner(),
            KnownAlgorithms.EcdsaP384 => new EcdsaP384Signer(),
            KnownAlgorithms.MlDsa65 => new MlDsaSigner(KnownAlgorithms.MlDsa65),
            KnownAlgorithms.MlDsa87 => new MlDsaSigner(KnownAlgorithms.MlDsa87),
            KnownAlgorithms.SlhDsa256s => new SlhDsaSigner(),
            KnownAlgorithms.Hybrid => new HybridSigner(new RsaSigner(), new MlDsaSigner(KnownAlgorithms.MlDsa87)),
            _ => throw new ArgumentException(
                $"Unknown signing algorithm: '{algorithmId}'. Supported: {string.Join(", ", _supported)}.",
                nameof(algorithmId))
        };
    }

    public static ImmutableArray<string> SupportedAlgorithms => _supported;

    /// <summary>
    /// Inspects a loaded cert and returns a fresh signer of the matching algorithm.
    /// Used when issuing leaf certs so the leaf is signed by the same algorithm as the CA.
    ///
    /// Hybrid certs are detected by the presence of the subjectAltPublicKeyInfo
    /// extension (OID 2.5.29.72). For hybrid, returns a HybridSigner composing
    /// the primary algorithm (from the cert's signature OID) and the alt algorithm
    /// (read from the altSignatureAlgorithm extension).
    /// </summary>
    public static IPqSigner CreateForCertificate(
        System.Security.Cryptography.X509Certificates.X509Certificate2 cert)
    {
        ArgumentNullException.ThrowIfNull(cert);

        // The signer must match the cert's OWN key(s). The cert's signature algorithm
        // (and altSignatureAlgorithm) belong to whoever signed it — the issuer — so they
        // only coincide with the subject key for self-signed roots. An ML-DSA-65
        // intermediate signed by an ML-DSA-87 root must reload as an ML-DSA-65 signer.
        var bcCert = DotNetUtilities.FromX509Certificate(cert);
        var primary = CreateForKey(bcCert.SubjectPublicKeyInfo.Algorithm);

        var altSpkiExt = cert.Extensions.FirstOrDefault(
            e => e.Oid?.Value == HybridExtensions.SubjectAltPublicKeyInfoOid.Id);
        if (altSpkiExt is not null)
        {
            // .NET's RawData is the extension's inner value (the SPKI SEQUENCE), unwrapped.
            var altSpki = SubjectPublicKeyInfo.GetInstance(Asn1Object.FromByteArray(altSpkiExt.RawData));
            return new HybridSigner(primary, CreateForKey(altSpki.Algorithm));
        }

        return primary;
    }

    private static IPqSigner CreateForKey(AlgorithmIdentifier key) => key.Algorithm.Id switch
    {
        "1.2.840.113549.1.1.1"  => new RsaSigner(),         // rsaEncryption
        "1.2.840.10045.2.1" => SecObjectIdentifiers.SecP384r1.Equals(key.Parameters)   // id-ecPublicKey
            ? new EcdsaP384Signer()
            : throw new NotSupportedException("Elliptic-curve issuers must use the P-384 curve."),
        "2.16.840.1.101.3.4.3.18" => new MlDsaSigner(KnownAlgorithms.MlDsa65), // id-ml-dsa-65
        "2.16.840.1.101.3.4.3.19" => new MlDsaSigner(KnownAlgorithms.MlDsa87), // id-ml-dsa-87
        "2.16.840.1.101.3.4.3.24" => new SlhDsaSigner(),    // id-slh-dsa-sha2-256s (NOT .20 — that's 128s)
        var oid => throw new NotSupportedException($"Unknown algorithm OID: '{oid}'.")
    };
}
