// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan.Remediate;

using Soverance.Certifactory.Scan.Risk;

/// <summary>
/// Turns a scored CBOM into an actionable remediation playbook. Reuses RiskScorer
/// for scores/ordering (never modifies it), then joins each asset with its custody,
/// role and purpose from the CBOM to choose an action + target algorithm.
/// Pure: no I/O, clock supplied by the caller.
/// </summary>
public static class RemediationPlanner
{
    public static RemediationPlan Plan(CbomDocument doc, RiskOptions options, DateTime now)
    {
        var assessment = RiskScorer.Score(doc, options, now);
        var graph = new CbomGraph(doc);

        bool custodyPresent = doc.Components.Any(c =>
            c.Properties?.Any(p => p.Name == "certifactory:certificate:custody") == true);
        // A tls-scan CBOM: its certificates were served by endpoints, so custody
        // can't be known from the scan at all (rather than merely missing).
        bool observedOverNetwork = doc.Components.Any(c =>
            c.CryptoProperties?.AssetType == "protocol");

        var certs = doc.Components
            .Where(c => c.CryptoProperties?.CertificateProperties?.SubjectName is not null)
            .ToLookup(c => c.CryptoProperties!.CertificateProperties!.SubjectName);
        var items = assessment.Assets.Select(a => PlanOne(a, graph, certs)).ToList();

        var controllable = items
            .Where(i => i.Action == RemediationAction.ReissuePqc)
            .OrderByDescending(i => i.Score).ThenBy(i => i.BomRef).ToList();

        return new RemediationPlan(
            TotalAssets: items.Count,
            ControllableCount: controllable.Count,
            VendorDependentCount: items.Count(i => i.Action == RemediationAction.MonitorVendor),
            ManualReviewCount: items.Count(i => i.Action == RemediationAction.ManualReview),
            AlreadySafeCount: items.Count(i => i.Action is RemediationAction.AlreadyHybrid or RemediationAction.None),
            Controllable: controllable,
            All: items,
            Options: options,
            Timestamp: assessment.Timestamp,
            CustodyPresent: custodyPresent,
            ObservedOverNetwork: observedOverNetwork,
            SafeOutsideCnsaCount: assessment.Assets.Count(a => a.AssetType == "certificate"
                && a.Readiness is RiskReadiness.QuantumSafe or RiskReadiness.Hybrid && a.Cnsa?.Level == CnsaLevel.NotListed));
    }

    private static RemediationItem PlanOne(AssetRisk asset, CbomGraph graph, ILookup<string, Component> certs)
    {
        // Hybrid by readiness, not by factor: a hybrid key exchange has factor 0
        // but is still hybrid, not "nothing to do".
        if (asset.Readiness == RiskReadiness.Hybrid)
            return Item(asset, RemediationAction.AlreadyHybrid, TargetAlgorithm.None, null);

        double rf = asset.Factors.ReadinessFactor;   // 1.0 vuln, 0.85 unknown, 0.35 hybrid cert, 0.0 safe
        if (rf <= 0.0)  return Item(asset, RemediationAction.None, TargetAlgorithm.None, null);
        if (rf < 0.85)  return Item(asset, RemediationAction.AlreadyHybrid, TargetAlgorithm.None, null);

        var comp = graph.ComponentFor(asset.BomRef);
        string? custody = Prop(comp, "certifactory:certificate:custody");
        if (custody is null)         return Item(asset, RemediationAction.ManualReview, TargetAlgorithm.None, null);
        if (custody != "owned-key")  return Item(asset, RemediationAction.MonitorVendor, TargetAlgorithm.None, null);

        string role = Prop(comp, "certifactory:certificate:role") ?? "leaf";
        string? purpose = Prop(comp, "certifactory:certificate:purpose");
        var target = AlgorithmPolicy.Recommend(role, UnderHybridCa(comp, graph, certs));
        string hint = BuildHint(AlgorithmPolicy.CommandName(role, purpose), ExtractCommonName(asset.Name), target);
        return Item(asset, RemediationAction.ReissuePqc, target, hint)
            with
            {
                IsRoot = role == "root-ca",
                IsLeaf = role is not ("root-ca" or "intermediate-ca"),
                IsEmail = purpose == "email",
                MissingIssuer = role == "root-ca" ? null : MissingIssuerOf(comp, certs)
            };
    }

    /// <summary>
    /// True when a hybrid CA sits anywhere above this certificate in the CBOM. The whole
    /// chain counts, not just the direct issuer: a classical intermediate under a hybrid
    /// root is itself reissued as hybrid, and then its leaves must be hybrid too.
    /// </summary>
    private static bool UnderHybridCa(Component? cert, CbomGraph graph, ILookup<string, Component> certsBySubject)
    {
        // Several certificates can share a CA's name (renewed or cross-signed), so follow them all.
        var seen = new HashSet<string>();
        var pending = new Queue<string?>(new[] { IssuerNameOf(cert) });
        while (pending.TryDequeue(out var issuer))
        {
            if (string.IsNullOrEmpty(issuer) || !seen.Add(issuer)) continue;
            foreach (var c in certsBySubject[issuer].Where(c => c.BomRef != cert!.BomRef))
            {
                if (graph.CertificateReadiness(c) == RiskReadiness.Hybrid) return true;
                pending.Enqueue(IssuerNameOf(c));
            }
        }
        return false;
    }

    private static string? MissingIssuerOf(Component? cert, ILookup<string, Component> certsBySubject)
    {
        var issuer = IssuerNameOf(cert);
        return string.IsNullOrEmpty(issuer) || certsBySubject[issuer].Any(c => c.BomRef != cert!.BomRef) ? null : issuer;
    }

    private static string? IssuerNameOf(Component? cert) => cert?.CryptoProperties?.CertificateProperties?.IssuerName;

    /// <summary>
    /// Extracts the value of the first CN= RDN from a subject DN (e.g.
    /// "CN=SOV-Lab, O=Foo" -> "SOV-Lab"), stopping at the next unescaped comma.
    /// The DN's escaping is undone, since commands take names literally. Falls back to
    /// the original string if no CN= is present. Simple and defensive, not a full
    /// RFC 4514 DN parser.
    /// </summary>
    private static string ExtractCommonName(string subjectDn)
    {
        const string marker = "CN=";
        int idx = subjectDn.IndexOf(marker, StringComparison.Ordinal);
        if (idx < 0) return subjectDn;

        var name = new System.Text.StringBuilder();
        for (int i = idx + marker.Length; i < subjectDn.Length && subjectDn[i] != ','; i++)
        {
            if (subjectDn[i] == '\\' && i + 1 < subjectDn.Length) i++;
            name.Append(subjectDn[i]);
        }
        return name.ToString().Trim();
    }

    /// <summary>
    /// Builds the copy-pasteable command hint for the recommended reissue,
    /// matching each command's real positional-argument shape (see Commands/*.cs).
    /// </summary>
    private static string BuildHint(string commandName, string cn, TargetAlgorithm target)
    {
        string algo = target.ToAlgorithmId();
        // A name from a scanned certificate is untrusted: one that a shell would act on inside
        // quotes must not end up in a command people paste.
        if (cn.Any(c => c is '"' or '\\' or '$' or '`' or '%' or '!' || char.IsControl(c))) cn = "<certificate-name>";
        return commandName switch
        {
            "ca" => $"certifactory ca \"{cn}\" <password> ./out --algorithm {algo}",
            "intermediate" => $"certifactory intermediate \"{cn}\" <password> <root-ca.pfx> <root-ca-pw> ./out --algorithm {algo}",
            "smime" => $"certifactory smime \"{cn}\" <password> <email> <issuing-ca.pfx> <issuing-ca-pw> ./out --algorithm {algo}",
            "codesign" => $"certifactory codesign \"{cn}\" <password> <issuing-ca.pfx> <issuing-ca-pw> ./out --org <organization> --algorithm {algo}",
            _    => $"certifactory server \"{cn}\" <password> <server-ip> <issuing-ca.pfx> <issuing-ca-pw> ./out --algorithm {algo}",
        };
    }

    private static RemediationItem Item(AssetRisk a, RemediationAction action, TargetAlgorithm t, string? hint)
        => new(a.BomRef, a.Name, a.Score, a.Grade, action, t, hint, ExpiredOn: a.ExpiredOn);

    private static string? Prop(Component? c, string name)
        => c?.Properties?.FirstOrDefault(p => p.Name == name)?.Value;
}
