// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;
using Soverance.Certifactory.Scan;
using Soverance.Certifactory.Scan.Risk;

public static class RiskCommand
{
    public static Command Build()
    {
        var inputOption = new Option<string?>("--input")
        {
            Description = "Read the CBOM from this file instead of stdin."
        };
        var formatOption = CbomInput.FormatOption();
        var reportOption = new Option<string?>("--report")
        {
            Description = "Also write a shareable Markdown risk report to this path."
        };
        var topOption = CbomInput.TopOption("Limit the prioritized list to the N highest-risk assets.");
        var quantumYearOption = new Option<int?>("--quantum-year")
        {
            Description = "Mosca override: estimated year a cryptographically-relevant quantum computer arrives."
        };
        var shelfLifeOption = new Option<double?>("--data-shelf-life")
        {
            Description = "Mosca override: years the protected data must remain confidential."
        };
        var migrationOption = new Option<double>("--migration-time")
        {
            Description = "Mosca override: years required to complete PQ migration (default 1).",
            DefaultValueFactory = _ => 1.0
        };
        var failOverOption = new Option<double?>("--fail-over")
        {
            Description = "Exit with code 2 if the inventory risk score exceeds this value (CI gate)."
        };

        var requireCnsaOption = new Option<string?>("--require-cnsa")
        {
            Description = "Exit with code 2 if any asset falls short of this NSA CNSA suite: 1.0 (classical, interim) or 2.0 (post-quantum) (CI gate)."
        };
        requireCnsaOption.AcceptOnlyFromAmong("1.0", "2.0");

        var cmd = new Command("risk", "Score a CycloneDX CBOM for post-quantum risk (per-asset scores + inventory grade).");
        cmd.Add(inputOption);
        cmd.Add(formatOption);
        cmd.Add(reportOption);
        cmd.Add(topOption);
        cmd.Add(quantumYearOption);
        cmd.Add(shelfLifeOption);
        cmd.Add(migrationOption);
        cmd.Add(failOverOption);
        cmd.Add(requireCnsaOption);

        cmd.SetAction(parseResult =>
        {
            var doc = CbomInput.Read(parseResult.GetValue(inputOption));
            if (doc is null) return 1;

            var options = new RiskOptions(
                TopN: parseResult.GetValue(topOption),
                QuantumYear: parseResult.GetValue(quantumYearOption),
                DataShelfLife: parseResult.GetValue(shelfLifeOption),
                MigrationYears: parseResult.GetValue(migrationOption),
                FailOver: parseResult.GetValue(failOverOption));

            var assessment = RiskScorer.Score(doc, options, DateTime.UtcNow);

            var format = parseResult.GetValue(formatOption);
            Console.Write(format == "json"
                ? RiskReportRenderer.Json(assessment)
                : RiskReportRenderer.Table(assessment, ConsoleText.AsciiOnly));
            Console.WriteLine();

            var reportPath = parseResult.GetValue(reportOption);
            if (reportPath is not null)
            {
                File.WriteAllText(reportPath, RiskReportRenderer.Markdown(assessment));
                Console.Error.WriteLine("Risk report written to " + reportPath);
            }

            bool failed = false;
            if (options.FailOver is not null && assessment.InventoryScore > options.FailOver.Value)
            {
                Console.Error.WriteLine(
                    $"Risk gate failed: inventory score {assessment.InventoryScore:0.0} > {options.FailOver.Value:0.0}");
                failed = true;
            }

            if (parseResult.GetValue(requireCnsaOption) is { } suite)
            {
                // A gate that checked nothing must not pass: the path scanned may be wrong.
                if (assessment.Assets.Count == 0)
                {
                    Console.Error.WriteLine("CNSA gate failed: the CBOM has no certificates or TLS endpoints to check.");
                    failed = true;
                }

                var below = assessment.BelowCnsa(suite == "2.0" ? CnsaLevel.Cnsa2 : CnsaLevel.Cnsa1);
                if (below.Count > 0)
                {
                    Console.Error.WriteLine($"CNSA gate failed: {below.Count} of {assessment.Assets.Count} assets fall short of CNSA {suite}:");
                    foreach (var a in below.Take(options.TopN))
                        Console.Error.WriteLine($"  {a.Name}: {string.Join("; ", a.Cnsa?.Reasons ?? Array.Empty<string>())}");
                    if (below.Count > options.TopN) Console.Error.WriteLine($"  and {below.Count - options.TopN} more");
                    failed = true;
                }
            }

            return failed ? 2 : 0;
        });

        return cmd;
    }
}
