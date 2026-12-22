// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan.Risk;

using System.Text;
using System.Text.Json;

/// <summary>Renders a <see cref="RiskAssessment"/> as a console table, a JSON
/// report, or a shareable Markdown report. Rendering only — never recomputes.</summary>
public static class RiskReportRenderer
{
    private const string EnrichmentNote =
        "Note: input CBOM lacked certifactory enrichment (cert role / key usage); " +
        "scores use conservative worst-case defaults.";

    private const string EmptyNote =
        "Note: the input CBOM contains no certificates or TLS endpoints, so there is nothing to score.";

    private static string? NoteFor(RiskAssessment a) =>
        a.Assets.Count == 0 ? EmptyNote : a.EnrichmentPresent ? null : EnrichmentNote;

    /// <summary>Suffix for an expired asset's name, shared with the remediation reports.</summary>
    internal static string Expired(string? expiredOn) => expiredOn is null ? "" : $" (expired {expiredOn})";

    private static string CnsaLine(RiskAssessment a)
    {
        int unknown = a.CnsaCount(CnsaLevel.Unknown);
        return $"NSA CNSA suites: {a.CnsaCount(CnsaLevel.Cnsa2)} in 2.0, {a.CnsaCount(CnsaLevel.Cnsa1)} in 1.0 (interim), " +
               $"{a.CnsaCount(CnsaLevel.NotListed)} in neither" + (unknown > 0 ? $", {unknown} can't tell" : "");
    }

    /// <param name="ascii">Use ASCII separators, for output encodings that lack the others.</param>
    public static string Table(RiskAssessment a, bool ascii = false)
    {
        var dash = ascii ? "-" : "—";
        var sb = new StringBuilder();
        sb.AppendLine();
        sb.AppendLine($"Post-quantum risk: {a.InventoryScore:0.0}/100  Grade {a.Grade} ({RiskGrade.Label(a.Grade)})");
        sb.AppendLine($"  F {a.BandCounts['F']}  D {a.BandCounts['D']}  C {a.BandCounts['C']}  B {a.BandCounts['B']}  A {a.BandCounts['A']}   ({a.Assets.Count} assets)");
        if (a.Assets.Count > 0) sb.AppendLine("  " + CnsaLine(a));
        if (NoteFor(a) is { } note) { sb.AppendLine(); sb.AppendLine(note); }
        if (a.Assets.Count == 0) return sb.ToString();
        sb.AppendLine();

        int n = Math.Min(a.Options.TopN, a.Assets.Count);
        sb.AppendLine($"Top {n} by risk:");
        for (int i = 0; i < n; i++)
        {
            var r = a.Assets[i];
            var drivers = r.Drivers.Count > 0 ? $" {dash} " + string.Join(", ", r.Drivers) : "";
            sb.AppendLine($"  {r.Score,5:0.0}  [{r.Grade}]  {r.Name}{Expired(r.ExpiredOn)}{drivers}");
        }
        return sb.ToString();
    }

    public static string Json(RiskAssessment a)
    {
        var projection = new
        {
            inventoryScore = a.InventoryScore,
            grade = a.Grade.ToString(),
            gradeLabel = RiskGrade.Label(a.Grade),
            timestamp = a.Timestamp,
            enrichmentPresent = a.EnrichmentPresent,
            bandCounts = a.BandCounts.ToDictionary(kv => kv.Key.ToString(), kv => kv.Value),
            assets = a.Assets.Select(r => new
            {
                bomRef = r.BomRef,
                name = r.Name,
                assetType = r.AssetType,
                score = r.Score,
                grade = r.Grade.ToString(),
                expired = r.ExpiredOn is not null,
                drivers = r.Drivers,
                cnsa = r.Cnsa is null ? null : new { level = CnsaSuite.Id(r.Cnsa.Level), reasons = r.Cnsa.Reasons },
                factors = new
                {
                    usage = r.Factors.Usage,
                    role = r.Factors.Role,
                    validity = r.Factors.Validity,
                    keyStrength = r.Factors.KeyStrength,
                    exposure = r.Factors.Exposure,
                    readinessFactor = r.Factors.ReadinessFactor
                }
            })
        };
        return JsonSerializer.Serialize(projection, new JsonSerializerOptions { WriteIndented = true });
    }

    private static void AppendCnsa(StringBuilder sb, RiskAssessment a)
    {
        sb.AppendLine("## NSA CNSA Suites");
        sb.AppendLine();
        sb.AppendLine("Compared with the algorithms in NSA's advisory \"Immediate Actions to Push Toward Post-Quantum\" " +
                      "(December 2026). CNSA 2.0 is its post-quantum suite, CNSA 1.0 the classical one it accepts in the " +
                      "meantime. Only US national security systems must follow them, and the risk score doesn't use them.");
        sb.AppendLine();
        sb.AppendLine("| Suite | Assets |");
        sb.AppendLine("|---|---|");
        sb.AppendLine($"| CNSA 2.0 | {a.CnsaCount(CnsaLevel.Cnsa2)} |");
        sb.AppendLine($"| CNSA 1.0 (interim) | {a.CnsaCount(CnsaLevel.Cnsa1)} |");
        sb.AppendLine($"| Neither | {a.CnsaCount(CnsaLevel.NotListed)} |");
        sb.AppendLine($"| Can't tell | {a.CnsaCount(CnsaLevel.Unknown)} |");
        sb.AppendLine();

        var outside = a.BelowCnsa(CnsaLevel.Cnsa1);
        if (outside.Count == 0) return;
        sb.AppendLine("| Asset | Outside the suites because |");
        sb.AppendLine("|---|---|");
        foreach (var r in outside.Take(a.Options.TopN))
            sb.AppendLine($"| {r.Name} | {string.Join("; ", r.Cnsa?.Reasons ?? Array.Empty<string>())} |");
        if (outside.Count > a.Options.TopN) sb.AppendLine($"| and {outside.Count - a.Options.TopN} more | see the JSON output |");
        sb.AppendLine();
    }

    public static string Markdown(RiskAssessment a)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# Post-Quantum Risk Report");
        sb.AppendLine();
        sb.AppendLine($"**Grade {a.Grade} ({RiskGrade.Label(a.Grade)})** — inventory score **{a.InventoryScore:0.0}/100**  ");
        sb.AppendLine($"Assessed {a.Timestamp} · {a.Assets.Count} assets");
        sb.AppendLine();
        if (NoteFor(a) is { } note) { sb.AppendLine($"> {note}"); sb.AppendLine(); }

        sb.AppendLine("## Posture");
        sb.AppendLine();
        sb.AppendLine("| Grade | Label | Count |");
        sb.AppendLine("|---|---|---|");
        foreach (var g in new[] { 'F', 'D', 'C', 'B', 'A' })
            sb.AppendLine($"| {g} | {RiskGrade.Label(g)} | {a.BandCounts[g]} |");
        sb.AppendLine();

        sb.AppendLine("## Prioritized Remediation");
        sb.AppendLine();
        sb.AppendLine("| # | Score | Grade | Asset | Type | Top risk drivers |");
        sb.AppendLine("|---|---|---|---|---|---|");
        int n = Math.Min(a.Options.TopN, a.Assets.Count);
        for (int i = 0; i < n; i++)
        {
            var r = a.Assets[i];
            sb.AppendLine($"| {i + 1} | {r.Score:0.0} | {r.Grade} | {r.Name}{Expired(r.ExpiredOn)} | {r.AssetType} | {string.Join("; ", r.Drivers)} |");
        }
        sb.AppendLine();

        if (a.Assets.Count > 0) AppendCnsa(sb, a);

        sb.AppendLine("## Methodology");
        sb.AppendLine();
        sb.AppendLine("Score = `100 × readinessFactor × exposure`, where exposure weights HNDL usage (0.40), asset role (0.25), validity window (0.20), and key strength (0.15). See the Certifactory README, \"Post-quantum risk scoring\", for the full ruleset.");
        if (a.Options.QuantumYear is not null && a.Options.DataShelfLife is not null)
        {
            sb.AppendLine();
            sb.AppendLine($"Mosca time-horizon applied: quantum-year {a.Options.QuantumYear}, data-shelf-life {a.Options.DataShelfLife} yr, migration {a.Options.MigrationYears} yr.");
        }
        return sb.ToString();
    }
}
