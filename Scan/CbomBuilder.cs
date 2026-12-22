// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan;

/// <summary>
/// Assembles discovered certificates into a CycloneDX 1.6 CBOM: one certificate
/// component per cert, deduplicated algorithm components (keyed by OID), a key
/// component per cert subject key, and a dependency graph wiring them together.
/// </summary>
public static class CbomBuilder
{
    public static CbomDocument Build(
        IEnumerable<DiscoveredCertificate> certs,
        string hostName,
        string timestamp,
        string toolVersion)
    {
        var components = new List<Component>();
        var dependencies = new List<Dependency>();
        var algComponents = new Dictionary<string, Component>(); // oid -> component (dedup)

        Component AlgorithmComponent(string oid)
        {
            if (algComponents.TryGetValue(oid, out var existing)) return existing;
            var cls = QuantumClassifier.Classify(oid);
            var comp = new Component
            {
                Type = "cryptographic-asset",
                BomRef = "alg:" + oid,
                Name = cls.Name,
                Properties = new List<Property>
                {
                    new() { Name = AlgorithmFamily.PropertyName, Value = cls.Family }
                },
                CryptoProperties = new CryptoProperties
                {
                    AssetType = "algorithm",
                    Oid = oid,
                    AlgorithmProperties = new AlgorithmProperties
                    {
                        Primitive = cls.Primitive,
                        ParameterSetIdentifier = cls.ParameterSetIdentifier,
                        NistQuantumSecurityLevel = cls.NistQuantumSecurityLevel,
                        CryptoFunctions = CryptoFunctionsFor(cls.Primitive)
                    }
                }
            };
            algComponents[oid] = comp;
            components.Add(comp);
            return comp;
        }

        foreach (var c in MergeDuplicates(certs))
        {
            var certRef = "cert:" + c.Sha256Thumbprint;
            var keyRef = "key:" + c.Sha256Thumbprint;

            var sigAlg = AlgorithmComponent(c.SignatureAlgorithmOid);
            var keyAlg = AlgorithmComponent(c.SubjectKeyAlgorithmOid);
            Component? altSigAlg = c.IsHybrid && c.AltSignatureAlgorithmOid is not null
                ? AlgorithmComponent(c.AltSignatureAlgorithmOid) : null;
            Component? altKeyAlg = c.IsHybrid && c.AltKeyAlgorithmOid is not null
                ? AlgorithmComponent(c.AltKeyAlgorithmOid) : null;

            var certProperties = new List<Property>
            {
                new() { Name = "certifactory:certificate:role", Value = RoleFor(c) }
            };
            if (c.Purpose is not null)
                certProperties.Add(new Property { Name = "certifactory:certificate:purpose", Value = c.Purpose });
            if (c.PssHash is not null)
                certProperties.Add(new Property { Name = CnsaSuite.PssHashPropertyName, Value = c.PssHash });
            // Custody is a tri-state: emit the property only when local key material
            // was actually inspected (owned-key / public-only). A null value means
            // custody is undetermined (e.g. a cert observed over the wire), so we omit
            // the property entirely rather than mislabel it public-only.
            if (c.HasPrivateKey is not null)
                certProperties.Add(new Property
                {
                    Name = "certifactory:certificate:custody",
                    Value = c.HasPrivateKey.Value ? "owned-key" : "public-only"
                });

            components.Add(new Component
            {
                Type = "cryptographic-asset",
                BomRef = certRef,
                Name = c.SubjectName,
                Properties = certProperties,
                CryptoProperties = new CryptoProperties
                {
                    AssetType = "certificate",
                    CertificateProperties = new CertificateProperties
                    {
                        SubjectName = c.SubjectName,
                        IssuerName = c.IssuerName,
                        NotValidBefore = Iso(c.NotBefore),
                        NotValidAfter = Iso(c.NotAfter),
                        SignatureAlgorithmRef = sigAlg.BomRef,
                        SubjectPublicKeyRef = keyRef,
                        CertificateFormat = "X.509"
                    }
                }
            });

            var keyProperties = new List<Property>
            {
                new() { Name = "certifactory:key:usage", Value = KeyUsageStringFor(c.KeyUsages) }
            };
            if (c.SubjectKeyCurve is not null)
                keyProperties.Add(new Property { Name = CnsaSuite.CurvePropertyName, Value = c.SubjectKeyCurve });

            components.Add(new Component
            {
                Type = "cryptographic-asset",
                BomRef = keyRef,
                // id-ecPublicKey is already named "EC public key"; don't double the suffix.
                Name = keyAlg.Name.EndsWith(" public key", StringComparison.Ordinal)
                    ? keyAlg.Name
                    : keyAlg.Name + " public key",
                Properties = keyProperties,
                CryptoProperties = new CryptoProperties
                {
                    AssetType = "related-crypto-material",
                    RelatedCryptoMaterialProperties = new RelatedCryptoMaterialProperties
                    {
                        Type = "public-key",
                        AlgorithmRef = keyAlg.BomRef,
                        Size = c.SubjectKeySizeBits,
                        State = "active"
                    }
                }
            });

            var certDeps = new List<string> { sigAlg.BomRef, keyRef };
            if (altSigAlg is not null) certDeps.Add(altSigAlg.BomRef);
            if (altKeyAlg is not null && altKeyAlg.BomRef != altSigAlg?.BomRef)
                certDeps.Add(altKeyAlg.BomRef);
            dependencies.Add(new Dependency { Ref = certRef, DependsOn = certDeps });
            dependencies.Add(new Dependency { Ref = keyRef, DependsOn = new List<string> { keyAlg.BomRef } });
        }

        var doc = new CbomDocument
        {
            Metadata = new Metadata
            {
                Timestamp = timestamp,
                Tools = new ToolsSection
                {
                    Components = new List<ToolComponent>
                    {
                        new() { Type = "application", Name = "certifactory", Version = toolVersion, Publisher = "Soverance Studios" }
                    }
                },
                Component = new Component { Type = "platform", BomRef = "host:" + hostName, Name = hostName }
            },
            Components = components,
            Dependencies = dependencies
        };
        CnsaSuite.Annotate(doc);
        return doc;
    }

    /// <summary>
    /// Collapses copies of the same certificate (same SHA-256 thumbprint, so identical
    /// DER) found at several locations — e.g. a public <c>.crt</c> beside the keyed
    /// <c>.pfx</c>. Every cert-derived field is identical across copies; only custody
    /// differs, so it merges to the strongest evidence: owned-key if ANY copy carried
    /// the private key, else public-only if any copy was inspected, else undetermined.
    /// First-seen order is preserved.
    /// </summary>
    private static IEnumerable<DiscoveredCertificate> MergeDuplicates(IEnumerable<DiscoveredCertificate> certs)
    {
        var merged = new Dictionary<string, DiscoveredCertificate>();
        var order = new List<string>();
        foreach (var c in certs)
        {
            if (!merged.TryGetValue(c.Sha256Thumbprint, out var existing))
            {
                merged[c.Sha256Thumbprint] = c;
                order.Add(c.Sha256Thumbprint);
                continue;
            }
            bool? custody = (existing.HasPrivateKey, c.HasPrivateKey) switch
            {
                (true, _) or (_, true) => true,
                (false, _) or (_, false) => false,
                _ => null
            };
            merged[c.Sha256Thumbprint] = existing with { HasPrivateKey = custody };
        }
        return order.Select(t => merged[t]);
    }

    private static string Iso(DateTime dt) =>
        dt.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ");

    // Intrinsic capability of the primitive — CycloneDX cryptoFunctions enum values.
    private static List<string>? CryptoFunctionsFor(string primitive) => primitive switch
    {
        "signature" => new() { "sign", "verify" },
        "pke"       => new() { "encrypt", "decrypt", "keygen" },
        "kem"       => new() { "encapsulate", "decapsulate", "keygen" },
        _           => null
    };

    private static string RoleFor(DiscoveredCertificate c) =>
        c.IsCertificateAuthority
            ? (c.IssuerName == c.SubjectName ? "root-ca" : "intermediate-ca")
            : "leaf";

    // Map the X.509 KeyUsage bit array to a coarse usage class for HNDL scoring.
    private static string KeyUsageStringFor(bool[]? ku)
    {
        if (ku is null || ku.Length < 5) return "unknown";
        bool sig = ku[0] || ku[1] || ku[5] || ku[6];        // digitalSignature, nonRepudiation, keyCertSign, cRLSign
        bool ke  = ku[2] || ku[3] || ku[4];                 // keyEncipherment, dataEncipherment, keyAgreement
        return (sig, ke) switch
        {
            (true, true)  => "both",
            (false, true) => "key-establishment",
            (true, false) => "signature",
            _             => "unknown"
        };
    }
}
