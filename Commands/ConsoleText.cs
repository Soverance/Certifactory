// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

internal static class ConsoleText
{
    /// <summary>
    /// True when stdout is piped or saved to a file in a legacy code page. The Windows
    /// default (437/850) has no arrow and writes it as a 0x1A control byte, so tables use
    /// ASCII separators there. Forcing UTF-8 instead would garble PowerShell pipelines,
    /// which decode a program's output with that same legacy code page.
    /// </summary>
    public static bool AsciiOnly =>
        Console.IsOutputRedirected && Console.OutputEncoding.CodePage != 65001;
}
