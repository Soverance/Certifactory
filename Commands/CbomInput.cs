// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;
using Soverance.Certifactory.Scan;

/// <summary>CBOM input and shared options for the commands that consume one (risk, remediate).</summary>
internal static class CbomInput
{
    /// <summary>
    /// Reads the CBOM from <paramref name="inputPath"/>, or from piped stdin when it is null.
    /// On any problem prints one line to stderr and returns null.
    /// </summary>
    public static CbomDocument? Read(string? inputPath)
    {
        try
        {
            if (inputPath is null && !Console.IsInputRedirected)
                throw new FormatException("no CBOM input. Pipe one in (certifactory scan ./certs | ...) or pass --input <file>.");
            if (inputPath is not null && !File.Exists(inputPath))
                throw new FormatException($"CBOM file not found: '{inputPath}'.");
            return CbomSerializer.Parse(inputPath is not null ? File.ReadAllText(inputPath) : Console.In.ReadToEnd());
        }
        catch (Exception ex) when (ex is FormatException or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("Error: " + ex.Message);
            return null;
        }
    }

    public static Option<string> FormatOption()
    {
        var option = new Option<string>("--format")
        {
            Description = "Console output format: table (default) or json.",
            DefaultValueFactory = _ => "table"
        };
        option.AcceptOnlyFromAmong("table", "json");
        return option;
    }

    public static Option<int> TopOption(string description)
    {
        var option = new Option<int>("--top") { Description = description, DefaultValueFactory = _ => 20 };
        option.Validators.Add(result =>
        {
            if (result.GetValueOrDefault<int>() < 1) result.AddError("--top must be at least 1.");
        });
        return option;
    }
}
