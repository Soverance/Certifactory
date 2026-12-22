// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan;

/// <summary>Where an asset stands against NSA's CNSA suites, worst first.</summary>
public enum CnsaLevel { NotListed, Unknown, Cnsa1, Cnsa2 }

/// <param name="Reasons">Why the level isn't higher; empty for CNSA 2.0.</param>
public record CnsaAssessment(CnsaLevel Level, IReadOnlyList<string> Reasons);

/// <summary>
/// Compares certificates and TLS endpoints in a CBOM with the algorithms in NSA's advisory
/// "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, December 2026): CNSA 2.0 is the
/// post-quantum suite, CNSA 1.0 the classical one it accepts in the meantime. The IETF drafts
/// that profile CNSA 2.0 for certificates (draft-jenkins-cnsa2-pkix-profile) and TLS 1.3
/// (draft-becker-cnsa2-tls-profile) settle what the advisory leaves open.
///
/// This is not a risk score. ML-DSA-65, for one, is a quantum-safe NIST standard that simply
/// isn't in the suite, and only US national security systems are bound by it.
/// </summary>
public static class CnsaSuite
{
    public const string PropertyName = "certifactory:cnsa";
    public const string ReasonPropertyName = "certifactory:cnsa:reason";

    /// <summary>The key's elliptic curve, e.g. "P-384": CycloneDX has no field for it on a key.</summary>
    public const string CurvePropertyName = "certifactory:key:curve";

    /// <summary>The hash an RSASSA-PSS signature uses, which its algorithm OID doesn't say.</summary>
    public const string PssHashPropertyName = "certifactory:certificate:pss-hash";

    /// <summary>The best ML-KEM-1024 group a server accepts besides the one it chose.</summary>
    public const string MlKem1024PropertyName = "certifactory:tls:ml-kem-1024";

    private const string Rsa = "1.2.840.113549.1.1.1";
    private const string RsaPss = "1.2.840.113549.1.1.10";
    private const string EcKey = "1.2.840.10045.2.1";
    private const string MlDsa87 = "2.16.840.1.101.3.4.3.19";
    private const string HashMlDsa87 = "2.16.840.1.101.3.4.3.34";
    private const string MlKem1024 = "2.16.840.1.101.3.4.4.3";

    // SHA-384 is CNSA 1.0's hash; CNSA 2.0 allows SHA-512 as well.
    private static readonly HashSet<string> Cnsa1Signatures = new()
    {
        "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13",   // RSA with SHA-384, SHA-512
        "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4",       // ECDSA with SHA-384, SHA-512
    };

    public static string Id(CnsaLevel level) => level switch
    {
        CnsaLevel.Cnsa2 => "cnsa-2.0",
        CnsaLevel.Cnsa1 => "cnsa-1.0",
        CnsaLevel.NotListed => "not-listed",
        _ => "unknown"
    };

    /// <summary>
    /// Assesses a certificate or protocol component; null for anything else. Worked out from
    /// the CBOM itself, not from the properties <see cref="Annotate"/> adds, so it also holds
    /// for a CBOM from an older version or another tool.
    /// </summary>
    public static CnsaAssessment? Assess(Component component, CbomGraph graph) =>
        component.CryptoProperties?.AssetType switch
        {
            "certificate" => Certificate(component, graph),
            "protocol" => Endpoint(component, graph),
            _ => null
        };

    /// <summary>Records the assessment on each component that doesn't have one yet.</summary>
    public static void Annotate(CbomDocument doc)
    {
        var graph = new CbomGraph(doc);
        foreach (var component in doc.Components)
        {
            if (component.Properties?.Any(p => p.Name == PropertyName) == true) continue;
            if (Assess(component, graph) is not { } assessment) continue;
            component.Properties ??= new List<Property>();
            component.Properties.Add(new Property { Name = PropertyName, Value = Id(assessment.Level) });
            component.Properties.AddRange(assessment.Reasons.Select(r => new Property { Name = ReasonPropertyName, Value = r }));
        }
    }

    /// <summary>
    /// A certificate stands where the weaker of its key and its issuer's signature stands. A
    /// hybrid certificate's alternative half doesn't count: the suites define no such
    /// certificates, and verifiers that don't know the extension rely on the classical half.
    /// </summary>
    private static CnsaAssessment Certificate(Component cert, CbomGraph graph)
    {
        var properties = cert.CryptoProperties?.CertificateProperties;
        var key = properties?.SubjectPublicKeyRef is { } keyRef ? graph.ComponentFor(keyRef) : null;
        return Combine(
            Signature(graph.OidOf(properties?.SignatureAlgorithmRef), Value(cert, PssHashPropertyName)),
            Key(graph.OidOf(graph.KeyAlgorithmRef(properties?.SubjectPublicKeyRef)),
                key?.CryptoProperties?.RelatedCryptoMaterialProperties?.Size,
                key is null ? null : Value(key, CurvePropertyName),
                codeSigning: Value(cert, "certifactory:certificate:purpose") == "code-signing"));
    }

    private static (CnsaLevel, string?) Signature(string? oid, string? pssHash)
    {
        if (oid is null) return (CnsaLevel.Unknown, "the signature algorithm isn't recorded");
        if (oid == MlDsa87) return (CnsaLevel.Cnsa2, null);
        if (Cnsa1Signatures.Contains(oid)) return (CnsaLevel.Cnsa1, Classical($"signed with {Name(oid)}"));
        if (oid == RsaPss)
            return pssHash is null ? (CnsaLevel.Unknown, "signed with RSASSA-PSS, whose hash isn't recorded")
                : pssHash is "SHA-384" or "SHA-512" ? (CnsaLevel.Cnsa1, Classical($"signed with RSASSA-PSS and {pssHash}"))
                : (CnsaLevel.NotListed, $"signed with RSASSA-PSS and {pssHash}; CNSA 1.0 needs SHA-384");
        return Other(oid, "signed with ", Name(oid).StartsWith("RSA with", StringComparison.Ordinal)
                                       || Name(oid).StartsWith("ECDSA with", StringComparison.Ordinal)
            ? "; CNSA 1.0 needs SHA-384" : null);
    }

    private static (CnsaLevel, string?) Key(string? oid, int? size, string? curve, bool codeSigning)
    {
        switch (oid)
        {
            case null: return (CnsaLevel.Unknown, "the key algorithm isn't recorded");
            case MlDsa87 or MlKem1024: return (CnsaLevel.Cnsa2, null);
            case Rsa or RsaPss:
                return size is null ? (CnsaLevel.Unknown, "RSA key of unrecorded size")
                    : size >= 3072 ? (CnsaLevel.Cnsa1, Classical($"RSA-{size} key"))
                    : (CnsaLevel.NotListed, $"RSA-{size} key; CNSA 1.0 needs at least 3072 bits");
            case EcKey:
                return curve is null ? (CnsaLevel.Unknown, "elliptic-curve key on an unrecorded curve")
                    : curve is "P-384" or "P-521" ? (CnsaLevel.Cnsa1, Classical($"{curve} key"))
                    : (CnsaLevel.NotListed, $"elliptic-curve key on {curve}; CNSA 1.0 needs P-384");
        }
        // Approved for one job: signing firmware and software.
        if (codeSigning && QuantumClassifier.IsStatefulHashBased(oid)) return (CnsaLevel.Cnsa2, null);
        return Other(oid, "", " key");
    }

    private static (CnsaLevel, string?) Other(string oid, string prefix, string? suffix)
    {
        var algorithm = QuantumClassifier.Classify(oid);
        string text = prefix + algorithm.Name + suffix;
        if (oid == HashMlDsa87) return (CnsaLevel.NotListed, text + "; CNSA 2.0 allows only plain ML-DSA-87");
        if (QuantumClassifier.IsStatefulHashBased(oid))
            return (CnsaLevel.NotListed, text + "; CNSA 2.0 allows it only for signing firmware and software");
        return algorithm.Readiness switch
        {
            PqReadiness.QuantumSafe => (CnsaLevel.NotListed,
                $"{text}; quantum-safe, but CNSA 2.0 lists only {(algorithm.Primitive == "kem" ? "ML-KEM-1024" : "ML-DSA-87")}"),
            PqReadiness.Vulnerable => (CnsaLevel.NotListed, suffix is not null && suffix.StartsWith(';') ? text : text + "; in neither suite"),
            _ => (CnsaLevel.Unknown, $"{prefix}unrecognized algorithm {oid}")
        };
    }

    private static CnsaAssessment Endpoint(Component endpoint, CbomGraph graph)
    {
        var protocol = endpoint.CryptoProperties?.ProtocolProperties;
        if (Tls.TlsVersionText.Parse(protocol) is not { } version)
            return new CnsaAssessment(CnsaLevel.Unknown, new[] { "not recorded as a TLS endpoint with a version" });

        var suites = protocol!.CipherSuites?.Select(s => s.Name).Where(s => !string.IsNullOrEmpty(s) && s != "UNKNOWN")
            .Distinct().ToList() ?? new List<string>();
        return Combine(
            version == 1.3m ? (CnsaLevel.Cnsa2, null)
                : version == 1.2m ? (CnsaLevel.Cnsa1, "uses TLS 1.2; CNSA 2.0 needs TLS 1.3")
                : version < 1.2m ? (CnsaLevel.NotListed,
                    $"uses {(version == 0 ? protocol.Version : $"TLS {version}")}; the advisory asks for TLS 1.3, or 1.2 where that isn't possible")
                : (CnsaLevel.Unknown, $"unrecognized TLS version {protocol.Version}"),
            CipherSuites(suites),
            KeyExchange(endpoint, graph, suites),
            // Certificates are rated separately, so a missing one would otherwise go unnoticed.
            graph.DependsOn(endpoint.BomRef).Any(r => r.StartsWith("cert:", StringComparison.Ordinal)
                                                      || graph.ComponentFor(r)?.CryptoProperties?.AssetType == "certificate")
                ? (CnsaLevel.Cnsa2, null)
                : (CnsaLevel.Unknown, "its certificate isn't recorded"));
    }

    // tls-scan records the suite the server chose; other tools list all that it accepts, and
    // then the weakest one counts. Names are IANA's (TLS_..._WITH_AES_256_GCM_SHA384) or
    // OpenSSL's (ECDHE-RSA-AES256-GCM-SHA384).
    private static (CnsaLevel, string?) CipherSuites(IReadOnlyCollection<string> suites)
    {
        if (suites.Count == 0) return (CnsaLevel.Unknown, "the cipher suite isn't recorded");

        static string Normal(string suite) => suite.ToUpperInvariant().Replace('-', '_').Replace("AES256", "AES_256");
        static bool Anonymous(string suite) =>
            suite.Contains("_ANON_") || suite.StartsWith("ADH_") || suite.StartsWith("AECDH_");

        var weak = suites.Where(s => Normal(s) is var n
            && (Anonymous(n) || !(n.Contains("AES_256") && n.EndsWith("SHA384", StringComparison.Ordinal)))).ToList();
        if (weak.Count == 0) return (CnsaLevel.Cnsa2, null);

        var known = weak.Where(s => Normal(s) is var n && KnownCiphers.Any(n.Contains)).ToList();
        if (known.Count == 0) return (CnsaLevel.Unknown, $"unrecognized cipher suite {string.Join(", ", weak)}");
        return known.Any(s => Anonymous(Normal(s)))
            ? (CnsaLevel.NotListed, $"uses {string.Join(", ", known)}; both suites need AES-256, SHA-384 and a certificate")
            : (CnsaLevel.NotListed, $"uses {string.Join(", ", known)}; both suites need AES-256 and SHA-384");
    }

    private static readonly string[] KnownCiphers =
        { "AES", "CHACHA20", "DES", "RC4", "RC2", "CAMELLIA", "ARIA", "SEED", "IDEA", "SM4", "NULL" };

    // The certificate's RSA key does the key exchange. OpenSSL's names for these start with the cipher.
    private static bool UsesRsaKeyExchange(string suite) =>
        suite.StartsWith("TLS_RSA_WITH_", StringComparison.OrdinalIgnoreCase)
        || suite.StartsWith("AES", StringComparison.OrdinalIgnoreCase);

    private static (CnsaLevel, string?) KeyExchange(Component endpoint, CbomGraph graph, IReadOnlyCollection<string> suites)
    {
        if (!graph.DependsOn(endpoint.BomRef).Any(r => r.StartsWith("alg:kex:", StringComparison.Ordinal)))
            return suites.Count > 0 && suites.All(UsesRsaKeyExchange)
                ? (CnsaLevel.Cnsa1, Classical("RSA key exchange"))   // its size is assessed with the certificate
                : (CnsaLevel.Unknown, "the key-exchange group isn't recorded");

        var kex = graph.KexFor(endpoint.BomRef);
        string also = Value(endpoint, MlKem1024PropertyName) is { } better
            ? $" (the server also accepts {KexClassifierName(better)})" : "";
        return kex.GroupName switch
        {
            "mlkem1024" => (CnsaLevel.Cnsa2, null),
            "secp384r1mlkem1024" => (CnsaLevel.Cnsa1,
                "SecP384r1MLKEM1024 key exchange: P-384 and ML-KEM-1024 combined; CNSA 2.0 calls for ML-KEM-1024 alone" + also),
            "secp384r1" or "secp521r1" or "ffdhe3072" or "ffdhe4096" or "ffdhe6144" or "ffdhe8192" =>
                (CnsaLevel.Cnsa1, Classical($"{kex.DisplayName} key exchange") + also),
            _ when Tls.KexClassifier.DhBits(kex.GroupName) is { } bits => bits >= 3072
                ? (CnsaLevel.Cnsa1, Classical($"{kex.DisplayName} key exchange"))
                : (CnsaLevel.NotListed, $"{kex.DisplayName} key exchange; CNSA 1.0 needs at least 3072 bits"),
            _ when kex.IsHybrid => (CnsaLevel.NotListed,
                $"{kex.DisplayName} key exchange; protects recorded traffic, but both of its parts are outside the suites" +
                (also.Length > 0 ? also : "; SecP384r1MLKEM1024 or ML-KEM-1024 would be in them")),
            _ when kex.Readiness == PqReadiness.QuantumSafe => (CnsaLevel.NotListed,
                $"{kex.DisplayName} key exchange; quantum-safe, but CNSA 2.0 lists only ML-KEM-1024" + also),
            _ when kex.Readiness == PqReadiness.Vulnerable => (CnsaLevel.NotListed,
                $"{kex.DisplayName} key exchange; in neither suite" + also),
            _ => (CnsaLevel.Unknown, "unrecognized key-exchange group")
        };
    }

    private static string KexClassifierName(string group) => Tls.KexClassifier.Classify(group).DisplayName;

    private static string Classical(string what) => what + " (classical)";

    private static CnsaAssessment Combine(params (CnsaLevel Level, string? Reason)[] parts)
    {
        // Only what holds the asset back: a classical key is beside the point if the hash is too weak.
        var level = parts.Min(p => p.Level);
        return new CnsaAssessment(level, level == CnsaLevel.Cnsa2
            ? Array.Empty<string>()
            : parts.Where(p => p.Level == level).Select(p => p.Reason).OfType<string>().Distinct().ToList());
    }

    private static string Name(string oid) => QuantumClassifier.Classify(oid).Name;

    private static string? Value(Component component, string name) =>
        component.Properties?.FirstOrDefault(p => p.Name == name)?.Value;
}
