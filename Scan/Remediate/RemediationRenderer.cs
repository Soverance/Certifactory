// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan.Remediate;

using System.Text;
using System.Text.Json;
using Soverance.Certifactory.Scan.Risk;

/// <summary>Renders a <see cref="RemediationPlan"/> as a console table, JSON, or a
/// shareable Markdown report. Rendering only — never recomputes.</summary>
public static class RemediationRenderer
{
    private const string CustodyNote =
        "Note: input CBOM lacked certificate custody enrichment; actionable assets " +
        "are listed as manual-review (cannot tell which keys you hold). Re-run via " +
        "`certifactory scan` to populate custody.";

    // tls-scan input: re-running tls-scan can never reveal custody, so point at
    // the server's own files instead, and at the provider for managed certs.
    private const string NetworkCustodyNote =
        "Note: these certificates were observed over the network (tls-scan), so " +
        "Certifactory cannot tell whether you hold their private keys; they are " +
        "listed as manual-review. For endpoints you operate, run `certifactory scan` " +
        "on the server's certificate files to see what you can reissue. Certificates " +
        "issued and managed by a CDN or hosting provider can only be changed by that provider.";

    private const string EmptyNote =
        "Note: the input CBOM contains no certificates or TLS endpoints, so there is nothing to remediate.";

    private static string? NoteFor(RemediationPlan p) =>
        p.TotalAssets == 0 ? EmptyNote : p.CustodyPresent ? null : p.ObservedOverNetwork ? NetworkCustodyNote : CustodyNote;

    private const string OrderNote =
        "Reissue CAs first, then issue the certificates beneath them from the new CA: " +
        "a certificate is only as strong as the CA that signs it.";

    private const string MlDsaLeafNote =
        "Some clients cannot use ML-DSA certificates yet. For those, create a hybrid root " +
        "(`certifactory ca ... --algorithm hybrid`) and issue the certificates from it with " +
        "`--algorithm hybrid`.";

    private const string EmailNote =
        "An ML-DSA or SLH-DSA S/MIME certificate can sign mail but not receive encrypted mail. " +
        "Keep the old certificate and key to read existing mail.";

    // Without the CA in the CBOM the plan can't see that it is classical (so a new certificate
    // from it would be no safer) or hybrid (so `hybrid` is the right algorithm).
    private static string MissingIssuerNote(IReadOnlyList<string> issuers) =>
        "The plan can't see every CA it depends on. Not in this CBOM: " +
        string.Join("; ", issuers.Take(3)) + (issuers.Count > 3 ? $"; and {issuers.Count - 3} more" : "") + ". " +
        "Scan them too before reissuing: if the CA is classical, replace it first, and if it is hybrid, " +
        "use `--algorithm hybrid`.";

    private static string OutsideCnsaNote(int count) =>
        $"{count} already-safe certificate{(count == 1 ? "" : "s")} use{(count == 1 ? "s" : "")} an algorithm that isn't " +
        "in NSA's CNSA suites, such as ML-DSA-65 or SHA-256. That matters only if you must follow them, as US " +
        "national security systems do; `certifactory risk` lists them.";

    /// <summary>What to know before running the commands, given everything in the plan.</summary>
    private static IEnumerable<string> ReissueNotes(RemediationPlan p)
    {
        if (p.Controllable.Any(i => !i.IsRoot)) yield return OrderNote;
        var missing = p.Controllable.Select(i => i.MissingIssuer).OfType<string>().Distinct().ToList();
        if (missing.Count > 0) yield return MissingIssuerNote(missing);
        if (p.Controllable.Any(i => i.IsLeaf && i.Target == TargetAlgorithm.MlDsa87)) yield return MlDsaLeafNote;
        if (p.Controllable.Any(i => i.IsEmail && i.Target != TargetAlgorithm.Hybrid)) yield return EmailNote;
        if (p.SafeOutsideCnsaCount > 0) yield return OutsideCnsaNote(p.SafeOutsideCnsaCount);
    }

    /// <param name="ascii">Use ASCII separators, for output encodings that lack the others.</param>
    public static string Table(RemediationPlan p, bool ascii = false)
    {
        var (sep, dash, arrow) = ascii ? (",", "-", "->") : (" ·", "—", "→");
        var sb = new StringBuilder();
        sb.AppendLine();
        sb.AppendLine($"Remediation plan: {p.ControllableCount} controllable{sep} " +
                      $"{p.VendorDependentCount} vendor-dependent{sep} " +
                      $"{p.ManualReviewCount} manual-review{sep} " +
                      $"{p.AlreadySafeCount} already safe  ({p.TotalAssets} assets)");
        if (NoteFor(p) is { } note) { sb.AppendLine(); sb.AppendLine(note); }
        if (p.TotalAssets == 0) return sb.ToString();
        sb.AppendLine();

        if (p.Controllable.Count == 0)
        {
            sb.AppendLine("No controllable assets to reissue.");
        }

        int n = Math.Min(p.Options.TopN, p.Controllable.Count);
        if (n > 0) sb.AppendLine($"Controllable {dash} fix these (worst first), top {n}:");
        for (int i = 0; i < n; i++)
        {
            var r = p.Controllable[i];
            sb.AppendLine($"  {r.Score,5:0.0}  [{r.Grade}]  {r.Name}{RiskReportRenderer.Expired(r.ExpiredOn)}   reissue {arrow} {r.Target.ToAlgorithmId()}");
            sb.AppendLine($"            {r.CommandHint}");
        }
        foreach (var reissueNote in ReissueNotes(p)) { sb.AppendLine(); sb.AppendLine("Note: " + reissueNote); }
        return sb.ToString();
    }

    public static string Json(RemediationPlan p)
    {
        var projection = new
        {
            controllableCount = p.ControllableCount,
            vendorDependentCount = p.VendorDependentCount,
            manualReviewCount = p.ManualReviewCount,
            alreadySafeCount = p.AlreadySafeCount,
            totalAssets = p.TotalAssets,
            custodyPresent = p.CustodyPresent,
            observedOverNetwork = p.ObservedOverNetwork,
            timestamp = p.Timestamp,
            notes = ReissueNotes(p),
            assets = p.All.Select(r => new
            {
                bomRef = r.BomRef,
                name = r.Name,
                score = r.Score,
                grade = r.Grade.ToString(),
                expired = r.ExpiredOn is not null,
                action = r.Action.ToString(),
                target = r.Target.ToAlgorithmId(),
                commandHint = r.CommandHint
            })
        };
        return JsonSerializer.Serialize(projection, new JsonSerializerOptions { WriteIndented = true });
    }

    public static string Markdown(RemediationPlan p)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# Post-Quantum Remediation Plan");
        sb.AppendLine();
        sb.AppendLine($"Assessed {p.Timestamp} · {p.TotalAssets} assets  ");
        sb.AppendLine($"**{p.ControllableCount} controllable · {p.VendorDependentCount} vendor-dependent · " +
                      $"{p.ManualReviewCount} manual-review · {p.AlreadySafeCount} already safe**");
        sb.AppendLine();
        if (NoteFor(p) is { } note) { sb.AppendLine($"> {note}"); sb.AppendLine(); }

        sb.AppendLine("## Controllable — Reissue as PQC");
        sb.AppendLine();
        sb.AppendLine("| # | Score | Grade | Asset | Target | Command |");
        sb.AppendLine("|---|---|---|---|---|---|");
        int n = Math.Min(p.Options.TopN, p.Controllable.Count);
        for (int i = 0; i < n; i++)
        {
            var r = p.Controllable[i];
            sb.AppendLine($"| {i + 1} | {r.Score:0.0} | {r.Grade} | {r.Name}{RiskReportRenderer.Expired(r.ExpiredOn)} | {r.Target.ToAlgorithmId()} | `{r.CommandHint}` |");
        }
        foreach (var reissueNote in ReissueNotes(p)) { sb.AppendLine(); sb.AppendLine($"> {reissueNote}"); }
        sb.AppendLine();
        sb.AppendLine("## Monitoring");
        sb.AppendLine();
        sb.AppendLine($"{p.VendorDependentCount} vendor-dependent trust anchor(s) — await a vendor PQC root; " +
                      "no direct action. See the full JSON output for the itemized list.");
        return sb.ToString();
    }
}
