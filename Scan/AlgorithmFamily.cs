// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan;

/// <summary>
/// The hardness assumption an algorithm's security rests on, emitted on every CBOM
/// algorithm component as <c>certifactory:algorithm:family</c>. It answers "where in
/// my inventory do I depend on X?" when cryptanalysis of one family advances.
/// Informational only: it never changes readiness or the risk score.
///
/// Reserved for when the classifiers learn the algorithms: <c>ntru-lattice</c>
/// (Falcon / FN-DSA — kept distinct from module lattices), <c>unstructured-lattice</c>
/// (FrodoKEM), <c>code-based</c> (HQC, Classic McEliece).
/// </summary>
public static class AlgorithmFamily
{
    public const string PropertyName = "certifactory:algorithm:family";

    public const string IntegerFactorization     = "integer-factorization";       // RSA
    public const string EllipticCurveDiscreteLog = "elliptic-curve-discrete-log"; // ECDSA, ECDH, X25519
    public const string FiniteFieldDiscreteLog   = "finite-field-discrete-log";   // FFDHE
    public const string ModuleLattice            = "module-lattice";              // ML-DSA, ML-KEM
    public const string HashBased                = "hash-based";                  // SLH-DSA
    public const string Unknown                  = "unknown";

    /// <summary>Display order for summaries: classical first, then post-quantum, unknown last.</summary>
    public static IReadOnlyList<string> All { get; } = new[]
    {
        IntegerFactorization, EllipticCurveDiscreteLog, FiniteFieldDiscreteLog,
        ModuleLattice, HashBased, Unknown
    };
}
