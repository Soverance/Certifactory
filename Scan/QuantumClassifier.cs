// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan;

/// <summary>Post-quantum posture of a cryptographic algorithm.</summary>
public enum PqReadiness
{
    /// <summary>Broken by a large-scale quantum computer (Shor): RSA, ECDSA, DH, ECDH.</summary>
    Vulnerable,
    /// <summary>A NIST PQC standard (FIPS 203/204/205).</summary>
    QuantumSafe,
    /// <summary>Not a public-key primitive whose posture we score (e.g. a bare hash, or unknown).</summary>
    NotApplicable
}

/// <summary>
/// Immutable classification of one algorithm, keyed by OID. Values map onto the
/// CycloneDX 1.6 algorithmProperties fields (primitive, nistQuantumSecurityLevel,
/// parameterSetIdentifier) plus our own readiness bucket for the summary.
/// </summary>
public record AlgorithmClassification(
    string Oid,
    string Name,
    string Primitive,
    PqReadiness Readiness,
    int NistQuantumSecurityLevel,
    string? ParameterSetIdentifier,
    string Family);

/// <summary>
/// Single source of truth mapping algorithm OIDs to their CBOM classification.
/// Covers the signature- and key-algorithm OIDs Certifactory itself emits, plus
/// the common classical algorithms a real host inventory turns up. Unknown OIDs
/// degrade gracefully to a NotApplicable, primitive="unknown" classification so
/// scanning never throws on an unrecognized asset.
/// </summary>
public static class QuantumClassifier
{
    private static readonly Dictionary<string, AlgorithmClassification> Table = Build();

    public static AlgorithmClassification Classify(string oid)
    {
        if (!string.IsNullOrEmpty(oid) && Table.TryGetValue(oid, out var hit))
            return hit;

        var safe = oid ?? "";
        return new AlgorithmClassification(
            Oid: safe,
            Name: $"Unknown ({safe})",
            Primitive: "unknown",
            Readiness: PqReadiness.NotApplicable,
            NistQuantumSecurityLevel: 0,
            ParameterSetIdentifier: null,
            Family: AlgorithmFamily.Unknown);
    }

    private static Dictionary<string, AlgorithmClassification> Build()
    {
        var t = new Dictionary<string, AlgorithmClassification>();

        void Add(string oid, string name, string primitive, PqReadiness r, int nist, string? param, string family)
            => t[oid] = new AlgorithmClassification(oid, name, primitive, r, nist, param, family);

        // --- Classical, quantum-vulnerable ---
        Add("1.2.840.113549.1.1.1",  "RSA",               "pke",       PqReadiness.Vulnerable, 0, null, AlgorithmFamily.IntegerFactorization); // rsaEncryption (key)
        Add("1.2.840.113549.1.1.11", "RSA with SHA-256",  "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.IntegerFactorization); // sha256WithRSAEncryption
        Add("1.2.840.113549.1.1.12", "RSA with SHA-384",  "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.IntegerFactorization);
        Add("1.2.840.113549.1.1.13", "RSA with SHA-512",  "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.IntegerFactorization);
        Add("1.2.840.10045.2.1",     "EC public key",     "pke",       PqReadiness.Vulnerable, 0, null, AlgorithmFamily.EllipticCurveDiscreteLog); // id-ecPublicKey (key)
        Add("1.2.840.10045.4.3.2",   "ECDSA with SHA-256","signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.EllipticCurveDiscreteLog);
        Add("1.2.840.10045.4.3.3",   "ECDSA with SHA-384","signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.EllipticCurveDiscreteLog);
        Add("1.2.840.10045.4.3.4",   "ECDSA with SHA-512","signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.EllipticCurveDiscreteLog);

        // --- Legacy / less common classical algorithms found in real OS stores (all Shor-breakable) ---
        Add("1.2.840.113549.1.1.2",  "RSA with MD2",      "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.IntegerFactorization);
        Add("1.2.840.113549.1.1.4",  "RSA with MD5",      "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.IntegerFactorization);
        Add("1.2.840.113549.1.1.5",  "RSA with SHA-1",    "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.IntegerFactorization);
        Add("1.2.840.113549.1.1.10", "RSASSA-PSS",        "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.IntegerFactorization);
        Add("1.2.840.113549.1.1.14", "RSA with SHA-224",  "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.IntegerFactorization);
        Add("1.2.840.10045.4.1",     "ECDSA with SHA-1",  "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.EllipticCurveDiscreteLog);
        Add("1.2.840.10045.4.3.1",   "ECDSA with SHA-224","signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.EllipticCurveDiscreteLog);
        Add("1.3.101.112",           "Ed25519",           "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.EllipticCurveDiscreteLog); // key + signature OID
        Add("1.3.101.113",           "Ed448",             "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.EllipticCurveDiscreteLog); // key + signature OID
        Add("1.2.840.10040.4.1",     "DSA",               "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.FiniteFieldDiscreteLog);   // id-dsa (key)
        Add("1.2.840.10040.4.3",     "DSA with SHA-1",    "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.FiniteFieldDiscreteLog);
        Add("2.16.840.1.101.3.4.3.2", "DSA with SHA-256", "signature", PqReadiness.Vulnerable, 0, null, AlgorithmFamily.FiniteFieldDiscreteLog);

        // --- NIST PQC standards, quantum-safe (FIPS 204 / 205) ---
        // ML-DSA parameter sets target NIST security categories 2/3/5.
        Add("2.16.840.1.101.3.4.3.17", "ML-DSA-44", "signature", PqReadiness.QuantumSafe, 2, "44", AlgorithmFamily.ModuleLattice);
        Add("2.16.840.1.101.3.4.3.18", "ML-DSA-65", "signature", PqReadiness.QuantumSafe, 3, "65", AlgorithmFamily.ModuleLattice);
        Add("2.16.840.1.101.3.4.3.19", "ML-DSA-87", "signature", PqReadiness.QuantumSafe, 5, "87", AlgorithmFamily.ModuleLattice);
        // SLH-DSA SHA2 parameter sets (small/fast omitted where not emitted by this tool).
        Add("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s", "signature", PqReadiness.QuantumSafe, 1, "128s", AlgorithmFamily.HashBased);
        Add("2.16.840.1.101.3.4.3.24", "SLH-DSA-SHA2-256s", "signature", PqReadiness.QuantumSafe, 5, "256s", AlgorithmFamily.HashBased);

        return t;
    }
}
