// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan.Tls;

using Soverance.Certifactory.Scan;

/// <summary>
/// Builds a CycloneDX 1.6 CBOM from TLS endpoint probe results. Served certificate
/// chains are routed through the shipped CbomBuilder (so cert/key/algorithm modeling
/// and dedup are identical to the file/store scan); each successful endpoint additionally
/// gets a protocol asset and a key-exchange algorithm asset wired by dependency.
/// </summary>
public static class TlsCbomBuilder
{
    public static CbomDocument Build(
        IEnumerable<TlsEndpointResult> endpoints,
        string hostName,
        string timestamp,
        string toolVersion,
        List<string>? warnings = null)
    {
        // An endpoint without a chain counts when the reason is known (see ChainUnavailableReason).
        var eps = endpoints.Where(e => e.Succeeded &&
            (e.Chain.Count > 0 || !string.IsNullOrEmpty(e.KexGroup) || e.ChainUnavailableReason is not null)).ToList();

        // 1) Base doc from all served certs via the shipped pipeline — this yields
        // all cert:/key:/alg: components + deps + metadata, already deduped.
        // A certificate that can't be described is left out; its endpoint stays.
        var discovered = new List<DiscoveredCertificate>();
        var leafRefs = new Dictionary<TlsEndpointResult, string>(ReferenceEqualityComparer.Instance);
        foreach (var e in eps)
        {
            for (int i = 0; i < e.Chain.Count; i++)
            {
                if (CertificateInspector.TryInspect(e.Chain[i], Source(e), hasPrivateKey: null, out var error) is { } d)
                {
                    discovered.Add(d);
                    if (i == 0) leafRefs[e] = "cert:" + d.Sha256Thumbprint;
                }
                else
                    warnings?.Add($"{e.Host}:{e.Port}: skipped a certificate it served: {error}");
            }
        }
        var doc = CbomBuilder.Build(discovered, hostName, timestamp, toolVersion);

        // Dedup KEX algorithm components by KexClassifier's canonical (case-
        // normalized) group key, so endpoints reporting the same group with
        // different casing (e.g. "X25519" vs "x25519") collapse to a single
        // component. The bom-ref itself preserves the first-seen raw casing.
        var kexRefByGroup = new Dictionary<string, string>();

        foreach (var e in eps)
        {
            // Reached through --connect-to: a distinct identity, so an origin scan and an
            // edge scan of the same hostname never collide when CBOMs are merged or diffed.
            var protoRef = e.ConnectTo is null
                ? $"protocol:tls:{e.Host}:{e.Port}"
                : $"protocol:tls:{e.Host}:{e.Port}@{e.ConnectTo}";
            var dependsOn = new List<string>();

            if (!string.IsNullOrEmpty(e.KexGroup))
            {
                var k = KexClassifier.Classify(e.KexGroup!);
                if (!kexRefByGroup.TryGetValue(k.GroupName, out var kexRef))
                {
                    kexRef = "alg:kex:" + e.KexGroup;
                    kexRefByGroup[k.GroupName] = kexRef;
                    doc.Components.Add(new Component
                    {
                        Type = "cryptographic-asset",
                        BomRef = kexRef,
                        Name = k.DisplayName,
                        // A hybrid group rests on two assumptions: one property per family
                        // (CycloneDX explicitly permits duplicate property names).
                        Properties = k.Families
                            .Select(f => new Property { Name = AlgorithmFamily.PropertyName, Value = f })
                            .ToList(),
                        CryptoProperties = new CryptoProperties
                        {
                            AssetType = "algorithm",
                            AlgorithmProperties = new AlgorithmProperties
                            {
                                Primitive = "key-agree",
                                NistQuantumSecurityLevel = k.NistQuantumSecurityLevel
                            }
                        }
                    });
                }
                dependsOn.Add(kexRef);
            }

            if (leafRefs.TryGetValue(e, out var leafRef)) dependsOn.Add(leafRef);

            var properties = new List<Property>();
            if (e.ConnectTo is not null)
                properties.Add(new Property { Name = ConnectToPropertyName, Value = e.ConnectTo });
            if (e.MlKem1024Group is not null)
                properties.Add(new Property { Name = CnsaSuite.MlKem1024PropertyName, Value = e.MlKem1024Group });

            doc.Components.Add(new Component
            {
                Type = "cryptographic-asset",
                BomRef = protoRef,
                Name = e.ConnectTo is null
                    ? $"TLS {e.TlsVersion} @ {e.Host}:{e.Port}"
                    : $"TLS {e.TlsVersion} @ {e.Host}:{e.Port} via {e.ConnectTo}",
                Properties = properties.Count == 0 ? null : properties,
                CryptoProperties = new CryptoProperties
                {
                    AssetType = "protocol",
                    ProtocolProperties = new ProtocolProperties
                    {
                        Version = e.TlsVersion,
                        CipherSuites = string.IsNullOrEmpty(e.CipherSuite)
                            ? null
                            : new List<CipherSuite> { new() { Name = e.CipherSuite! } }
                    }
                }
            });

            doc.Dependencies.Add(new Dependency { Ref = protoRef, DependsOn = dependsOn });
        }

        CnsaSuite.Annotate(doc);
        return doc;
    }

    /// <summary>Property on a protocol asset recording the host:port actually dialed
    /// when --connect-to redirected the probe.</summary>
    public const string ConnectToPropertyName = "certifactory:tls:connect-to";

    private static string Source(TlsEndpointResult e) =>
        e.ConnectTo is null ? $"tls:{e.Host}:{e.Port}" : $"tls:{e.Host}:{e.Port}@{e.ConnectTo}";
}
