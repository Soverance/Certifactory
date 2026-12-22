// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;
using Soverance.Certifactory.Scan;
using Soverance.Certifactory.Scan.Tls;

public static class TlsScanCommand
{
    public static Command Build()
    {
        var targetsArg = new Argument<string[]>("targets")
        { Description = "TLS endpoints as host:port (e.g. example.com:443).", Arity = ArgumentArity.ZeroOrMore };
        var targetsFile = new Option<string?>("--targets-file") { Description = "File with one host:port per line (# comments allowed)." };
        var output = new Option<string?>("--output") { Description = "Write the CBOM to this file instead of stdout." };
        var summary = new Option<bool>("--summary") { Description = "Print a post-quantum readiness summary to stderr." };
        var timeout = new Option<int>("--timeout")
        {
            Description = "Time limit in seconds for each connection attempt, TCP connect and TLS handshake together. A target gets up to four attempts.",
            DefaultValueFactory = _ => 10
        };
        var concurrency = new Option<int>("--concurrency")
        {
            Description = "Maximum number of targets probed at the same time.",
            DefaultValueFactory = _ => 8
        };
        RequireAtLeastOne(timeout);
        RequireAtLeastOne(concurrency);
        var connectTo = new Option<string[]>("--connect-to")
        {
            Description = "HOST:PORT:CONNECT_HOST:CONNECT_PORT (curl syntax, repeatable). Dial CONNECT_HOST:CONNECT_PORT " +
                          "for targets matching HOST:PORT while still sending HOST as SNI, e.g. to scan an origin behind " +
                          "a CDN through an ssh port-forward. Empty HOST/PORT match any; empty CONNECT parts keep the target's.",
            Arity = ArgumentArity.ZeroOrMore,
            AllowMultipleArgumentsPerToken = false
        };

        var cmd = new Command("tls-scan", "Probe TLS endpoints and emit a CycloneDX 1.6 CBOM. Makes outbound connections only to the named targets (or their --connect-to addresses) — you must be authorized to scan them.");
        cmd.Add(targetsArg); cmd.Add(targetsFile); cmd.Add(output); cmd.Add(summary); cmd.Add(timeout); cmd.Add(concurrency); cmd.Add(connectTo);

        cmd.SetAction(parseResult =>
        {
            var opts = new TlsScanOptions(
                Targets: parseResult.GetValue(targetsArg) ?? System.Array.Empty<string>(),
                TargetsFile: parseResult.GetValue(targetsFile),
                OutputPath: parseResult.GetValue(output),
                Summary: parseResult.GetValue(summary),
                TimeoutSeconds: parseResult.GetValue(timeout),
                Concurrency: parseResult.GetValue(concurrency),
                ConnectTo: parseResult.GetValue(connectTo));

            if (opts.Targets.Count == 0 && opts.TargetsFile is null)
            {
                Console.Error.WriteLine("Error: no targets given. Pass one or more host:port targets, or --targets-file.");
                return 1;
            }

            var result = TlsScanRunner.Run(opts, Environment.MachineName,
                DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"), Common.GetAssemblyVersion());

            var json = CbomSerializer.Serialize(result.Document);
            if (opts.OutputPath is not null) { File.WriteAllText(opts.OutputPath, json); Console.Error.WriteLine("CBOM written to " + opts.OutputPath); }
            else Console.WriteLine(json);

            if (opts.Summary)
                Console.Error.Write(ScanSummary.Render(ScanSummary.Compute(result.Document)));

            foreach (var w in result.Warnings) Console.Error.WriteLine("warning: " + w);

            if (result.ScannedCount > 0) return 0;
            Console.Error.WriteLine("Error: no target could be scanned.");
            return 1;
        });

        return cmd;
    }

    private static void RequireAtLeastOne(Option<int> option) =>
        option.Validators.Add(result =>
        {
            // A token that isn't a number already has its own parse error.
            if (result.Tokens.Count == 1 && int.TryParse(result.Tokens[0].Value, out var n) && n < 1)
                result.AddError($"{option.Name} must be at least 1.");
        });
}
