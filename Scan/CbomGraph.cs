// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan;

using System.Globalization;
using Soverance.Certifactory.Scan.Risk;
using Soverance.Certifactory.Scan.Tls;

/// <summary>
/// Read-only view over a CBOM's component + dependency graph. Resolves a
/// certificate (or key) component to the algorithm classifications it depends on,
/// and a TLS protocol component to its key-exchange classification. Duplicate
/// dependency refs are tolerated (first-seen wins) so a malformed doc never throws.
/// Shared by <see cref="ScanSummary"/> and the risk scorer.
/// </summary>
public sealed class CbomGraph
{
    private readonly Dictionary<string, List<string>> _dependsOn;
    private readonly Dictionary<string, Component> _byRef;

    public CbomGraph(CbomDocument doc)
    {
        _dependsOn = doc.Dependencies
            .GroupBy(d => d.Ref)
            .ToDictionary(g => g.Key, g => g.First().DependsOn);
        _byRef = doc.Components
            .GroupBy(c => c.BomRef)
            .ToDictionary(g => g.Key, g => g.First());
    }

    public IReadOnlyList<string> DependsOn(string bomRef)
        => _dependsOn.TryGetValue(bomRef, out var on) ? on : System.Array.Empty<string>();

    public Component? ComponentFor(string bomRef)
        => _byRef.TryGetValue(bomRef, out var c) ? c : null;

    public IReadOnlyList<AlgorithmClassification> AlgorithmsFor(string componentRef)
    {
        var result = new List<AlgorithmClassification>();
        foreach (var r in DependsOn(componentRef))
        {
            var comp = ComponentFor(r);
            var props = comp?.CryptoProperties;
            if (props?.AssetType == "algorithm" && props.Oid is not null)
            {
                result.Add(QuantumClassifier.Classify(props.Oid));
            }
            else if (props?.AssetType == "related-crypto-material")
            {
                foreach (var kr in DependsOn(r))
                {
                    var kc = ComponentFor(kr)?.CryptoProperties;
                    if (kc?.AssetType == "algorithm" && kc.Oid is not null)
                        result.Add(QuantumClassifier.Classify(kc.Oid));
                }
            }
        }
        return result;
    }

    /// <summary>
    /// A certificate is only as strong as the weaker of its own key and the signature its
    /// issuer put on it, so the worst of those two decides. Only the certificate's own
    /// alternative (X.509:2019) signature or key can lift it to Hybrid: an RSA key signed
    /// by an ML-DSA CA, or an ML-DSA key signed by an RSA CA, is still vulnerable.
    /// </summary>
    public RiskReadiness CertificateReadiness(Component cert)
    {
        var cp = cert.CryptoProperties?.CertificateProperties;
        var sigRef = cp?.SignatureAlgorithmRef;
        var keyRef = cp?.SubjectPublicKeyRef;

        // A third-party CBOM may omit a ref, leaving no way to tell an alternative algorithm
        // from a primary one: treat every algorithm as primary. When just one is given, the
        // other half is missing, so nothing known about the rest can make it safe.
        if (sigRef is null || keyRef is null)
        {
            var known = AlgorithmsFor(cert.BomRef).Select(a => a.Readiness).ToList();
            if (sigRef is not null) known.Add(ReadinessOf(sigRef));
            if (keyRef is not null) known.Add(ReadinessOf(KeyAlgorithmRef(keyRef)));
            bool halfMissing = (sigRef is null) != (keyRef is null) && !ListsKey(cert, sigRef);
            if (halfMissing) known.Add(PqReadiness.NotApplicable);
            return Worst(known);
        }

        var keyAlgRef = KeyAlgorithmRef(keyRef);

        var primary = Worst(new[] { ReadinessOf(sigRef), ReadinessOf(keyAlgRef) });
        if (primary != RiskReadiness.Vulnerable) return primary;

        bool safeAlt = DependsOn(cert.BomRef)
            .Where(r => r != sigRef && r != keyRef && r != keyAlgRef)
            .Any(r => ReadinessOf(r) == PqReadiness.QuantumSafe);
        return safeAlt ? RiskReadiness.Hybrid : RiskReadiness.Vulnerable;
    }

    /// <summary>The bom-ref of the algorithm a key uses, or null.</summary>
    public string? KeyAlgorithmRef(string? keyRef) => keyRef is null ? null :
        ComponentFor(keyRef)?.CryptoProperties?.RelatedCryptoMaterialProperties?.AlgorithmRef
            ?? DependsOn(keyRef).FirstOrDefault();

    // The key can be listed as a dependency even when subjectPublicKeyRef is absent.
    private bool ListsKey(Component cert, string? sigRef) =>
        sigRef is not null && DependsOn(cert.BomRef).Any(r =>
            ComponentFor(r)?.CryptoProperties?.AssetType == "related-crypto-material");

    /// <summary>
    /// The certificate's expiry date (yyyy-MM-dd) if it had expired by <paramref name="now"/>,
    /// else null.
    /// </summary>
    public static string? ExpiredOn(Component cert, DateTime now) =>
        DateTime.TryParse(cert.CryptoProperties?.CertificateProperties?.NotValidAfter,
            CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal,
            out var notAfter) && notAfter < now.ToUniversalTime()
            ? notAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
            : null;

    /// <summary>The OID of an algorithm component, or null.</summary>
    public string? OidOf(string? algorithmRef) =>
        algorithmRef is null ? null : ComponentFor(algorithmRef)?.CryptoProperties?.Oid;

    private PqReadiness ReadinessOf(string? algorithmRef) =>
        OidOf(algorithmRef) is { } oid
            ? QuantumClassifier.Classify(oid).Readiness
            : PqReadiness.NotApplicable;

    private static RiskReadiness Worst(IReadOnlyCollection<PqReadiness> algorithms) =>
        algorithms.Contains(PqReadiness.Vulnerable) ? RiskReadiness.Vulnerable :
        algorithms.Count == 0 || algorithms.Contains(PqReadiness.NotApplicable) ? RiskReadiness.Unknown :
        RiskReadiness.QuantumSafe;

    public KexClassification KexFor(string protocolRef)
    {
        var kexRef = DependsOn(protocolRef).FirstOrDefault(r => r.StartsWith("alg:kex:"));
        var groupName = kexRef is not null ? kexRef["alg:kex:".Length..] : "";
        return KexClassifier.Classify(groupName);
    }
}
