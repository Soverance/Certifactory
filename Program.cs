// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory;

using System.CommandLine;
using Soverance.Certifactory.Commands;

class Program
{
    static int Main(string[] args)
    {
        var root = new RootCommand("Soverance Studios - Certifactory certificate generation utility.");
        root.Add(CaCommand.Build());
        root.Add(IntermediateCommand.Build());
        root.Add(ServerCommand.Build());
        root.Add(SmimeCommand.Build());
        root.Add(CodeSignCommand.Build());
        root.Add(MiscCommands.BuildTestPfxCommand());
        root.Add(MiscCommands.BuildExportCommand());
        root.Add(MiscCommands.BuildSshCommand());
        root.Add(MiscCommands.BuildGpgCommand());
        root.Add(MiscCommands.BuildVersionCommand());
        root.Add(ScanCommand.Build());
        root.Add(TlsScanCommand.Build());
        root.Add(RiskCommand.Build());
        root.Add(RemediateCommand.Build());

        try
        {
            // Let exceptions reach the catch below so users get a one-line "Error: ..."
            // (e.g. an issuer refused for a two-tier violation) instead of a stack trace.
            return root.Parse(args).Invoke(new InvocationConfiguration { EnableDefaultExceptionHandler = false });
        }
        catch (Exception ex)
        {
            // ArgumentException appends " (Parameter 'x')" to Message — noise for CLI users.
            var message = ex is ArgumentException { ParamName: { } p } ae
                ? ae.Message.Replace($" (Parameter '{p}')", "")
                : ex.Message;
            Console.Error.WriteLine("Error: " + message);
            return 1;
        }
    }
}
