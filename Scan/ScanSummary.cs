// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan;

using System.Text;
using Soverance.Certifactory.Scan.Tls;

public record PqReadinessCounts(
    int Vulnerable, int Transitional, int QuantumSafe,
    int CertificateCount, int KeyCount, int AlgorithmCount,
    int TlsEndpointCount = 0, int TlsVulnerableKex = 0, int TlsHybridKex = 0, int TlsSafeKex = 0,
    IReadOnlyList<FamilyCount>? Families = null);

/// <summary>How many certificates / TLS endpoints depend on one hardness-assumption family.
/// A hybrid asset counts once in each of its families.</summary>
public record FamilyCount(string Family, int Certificates, int Endpoints);

/// <summary>
/// Derives a post-quantum readiness summary from a built CBOM and renders the
/// human table printed to stderr by `scan --summary`.
/// </summary>
public static class ScanSummary
{
    public static PqReadinessCounts Compute(CbomDocument doc)
    {
        var graph = new CbomGraph(doc);

        int vuln = 0, trans = 0, safe = 0, certs = 0;
        foreach (var comp in doc.Components)
        {
            if (comp.CryptoProperties?.AssetType != "certificate") continue;
            certs++;

            var readinesses = graph.AlgorithmsFor(comp.BomRef).Select(a => a.Readiness).ToList();
            bool hasVuln = readinesses.Contains(PqReadiness.Vulnerable);
            bool hasSafe = readinesses.Contains(PqReadiness.QuantumSafe);

            if (hasVuln && hasSafe) trans++;
            else if (hasSafe) safe++;
            else vuln++; // vulnerable or unknown-classical => pessimistic bucket
        }

        int keys = doc.Components.Count(c => c.CryptoProperties?.AssetType == "related-crypto-material");
        int algs = doc.Components.Count(c => c.CryptoProperties?.AssetType == "algorithm");

        int tlsEndpoints = 0, tlsVulnKex = 0, tlsHybridKex = 0, tlsSafeKex = 0;
        foreach (var comp in doc.Components)
        {
            if (comp.CryptoProperties?.AssetType != "protocol") continue;
            tlsEndpoints++;

            var kex = graph.KexFor(comp.BomRef);
            if (kex.IsHybrid) tlsHybridKex++;
            else if (kex.Readiness == PqReadiness.QuantumSafe) tlsSafeKex++;
            else tlsVulnKex++; // vulnerable or unknown group => pessimistic bucket
        }

        return new PqReadinessCounts(vuln, trans, safe, certs, keys, algs, tlsEndpoints, tlsVulnKex, tlsHybridKex, tlsSafeKex,
            ComputeFamilies(doc, graph));
    }

    /// <summary>
    /// Certificates count toward the families of their signature, subject-key and alt
    /// algorithms. A TLS endpoint counts toward its key-exchange group's families plus
    /// those of the leaf certificate it served (authentication is part of the endpoint's
    /// exposure). Families with no dependents are omitted; order follows AlgorithmFamily.All.
    /// </summary>
    private static IReadOnlyList<FamilyCount> ComputeFamilies(CbomDocument doc, CbomGraph graph)
    {
        var certCounts = new Dictionary<string, int>();
        var endpointCounts = new Dictionary<string, int>();

        static void Tally(Dictionary<string, int> counts, IEnumerable<string> families)
        {
            foreach (var f in families.Distinct())
                counts[f] = counts.GetValueOrDefault(f) + 1;
        }

        foreach (var comp in doc.Components)
        {
            switch (comp.CryptoProperties?.AssetType)
            {
                case "certificate":
                    Tally(certCounts, graph.AlgorithmsFor(comp.BomRef).Select(a => a.Family));
                    break;

                case "protocol":
                    var deps = graph.DependsOn(comp.BomRef);
                    var families = deps
                        .Where(r => r.StartsWith("cert:"))
                        .SelectMany(r => graph.AlgorithmsFor(r).Select(a => a.Family))
                        .ToList();
                    if (deps.Any(r => r.StartsWith("alg:kex:")))
                        families.AddRange(graph.KexFor(comp.BomRef).Families);
                    Tally(endpointCounts, families);
                    break;
            }
        }

        // Known families in display order, then anything unrecognized (defensive).
        var order = AlgorithmFamily.All
            .Concat(certCounts.Keys.Concat(endpointCounts.Keys).Except(AlgorithmFamily.All).Order());
        return order
            .Select(f => new FamilyCount(f, certCounts.GetValueOrDefault(f), endpointCounts.GetValueOrDefault(f)))
            .Where(fc => fc.Certificates > 0 || fc.Endpoints > 0)
            .ToList();
    }

    public static string Render(PqReadinessCounts c)
    {
        var sb = new StringBuilder();
        sb.AppendLine();
        sb.AppendLine($"Scanned {c.CertificateCount} certificates | {c.KeyCount} keys | {c.AlgorithmCount} distinct algorithms");
        sb.AppendLine();
        sb.AppendLine("Post-quantum readiness");
        sb.AppendLine($"  [!]  {c.Vulnerable,3} quantum-vulnerable");
        sb.AppendLine($"  [~]  {c.Transitional,3} hybrid (transitional)");
        sb.AppendLine($"  [ok] {c.QuantumSafe,3} quantum-safe");

        if (c.TlsEndpointCount > 0)
        {
            sb.AppendLine();
            sb.AppendLine($"TLS endpoints ({c.TlsEndpointCount} scanned)");
            sb.AppendLine($"  [!]  {c.TlsVulnerableKex,3} quantum-vulnerable key exchange");
            sb.AppendLine($"  [~]  {c.TlsHybridKex,3} hybrid key exchange (transitional)");
            sb.AppendLine($"  [ok] {c.TlsSafeKex,3} quantum-safe key exchange");
        }

        if (c.Families is { Count: > 0 })
        {
            bool showEndpoints = c.TlsEndpointCount > 0;
            sb.AppendLine();
            sb.AppendLine(showEndpoints
                ? "Algorithm families (certificates / endpoints)"
                : "Algorithm families (certificates)");
            foreach (var f in c.Families)
                sb.AppendLine(showEndpoints
                    ? $"  {f.Family,-28} {f.Certificates,3} / {f.Endpoints}"
                    : $"  {f.Family,-28} {f.Certificates,3}");
        }

        return sb.ToString();
    }
}
