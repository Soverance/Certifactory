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
        string toolVersion)
    {
        var eps = endpoints.Where(e => e.Succeeded && e.Chain.Count > 0).ToList();

        // 1) Base doc from all served certs via the shipped pipeline — this yields
        // all cert:/key:/alg: components + deps + metadata, already deduped.
        var discovered = eps
            .SelectMany(e => e.Chain.Select(c => CertificateInspector.Inspect(c, Source(e), hasPrivateKey: null)))
            .ToList();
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
            var leaf = CertificateInspector.Inspect(e.Chain[0], Source(e), hasPrivateKey: null);
            var leafRef = "cert:" + leaf.Sha256Thumbprint;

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

            dependsOn.Add(leafRef);

            doc.Components.Add(new Component
            {
                Type = "cryptographic-asset",
                BomRef = protoRef,
                Name = e.ConnectTo is null
                    ? $"TLS {e.TlsVersion} @ {e.Host}:{e.Port}"
                    : $"TLS {e.TlsVersion} @ {e.Host}:{e.Port} via {e.ConnectTo}",
                Properties = e.ConnectTo is null
                    ? null
                    : new List<Property> { new() { Name = ConnectToPropertyName, Value = e.ConnectTo } },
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

        return doc;
    }

    /// <summary>Property on a protocol asset recording the host:port actually dialed
    /// when --connect-to redirected the probe.</summary>
    public const string ConnectToPropertyName = "certifactory:tls:connect-to";

    private static string Source(TlsEndpointResult e) =>
        e.ConnectTo is null ? $"tls:{e.Host}:{e.Port}" : $"tls:{e.Host}:{e.Port}@{e.ConnectTo}";
}
