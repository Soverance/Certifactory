// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

/// <summary>
/// Resolves a password argument. A literal works, but leaves the password in shell history
/// and process listings, so every password argument also accepts OpenSSL-style sources:
/// <c>-</c> (hidden prompt, or one line of stdin when piped), <c>file:PATH</c>,
/// <c>env:NAME</c>, and <c>pass:TEXT</c> for a literal that looks like one of the others.
/// </summary>
public static class PasswordInput
{
    /// <summary>Appended to the description of every password argument.</summary>
    public const string Help = "Use - to be prompted, file:PATH or env:NAME to keep it off the command line.";

    /// <param name="value">The argument as typed.</param>
    /// <param name="what">What the password is for, used in prompts and errors (e.g. "PFX password").</param>
    /// <param name="isNew">True when it will protect a new file: it must not be empty, and a prompt asks twice.</param>
    public static string Resolve(string value, string what, bool isNew = false)
    {
        string password =
            value == "-" ? FromConsole(what, isNew) :
            value.StartsWith("file:", StringComparison.Ordinal) ? FromFile(value["file:".Length..], what) :
            value.StartsWith("env:", StringComparison.Ordinal) ? FromEnvironment(value["env:".Length..], what) :
            value.StartsWith("pass:", StringComparison.Ordinal) ? value["pass:".Length..] :
            value;

        if (isNew && password.Length == 0)
            throw new ArgumentException($"The {what} must not be empty.");
        return password;
    }

    // Only the line ending is dropped: leading and trailing spaces can be part of a password.
    private static string FromFile(string path, string what)
    {
        if (!File.Exists(path))
            throw new ArgumentException($"File for the {what} not found: '{path}'.");
        return File.ReadAllText(path).TrimEnd('\r', '\n');
    }

    private static string FromEnvironment(string name, string what) =>
        Environment.GetEnvironmentVariable(name)
            ?? throw new ArgumentException($"Environment variable '{name}' for the {what} is not set.");

    // One reader for the whole run: it reads ahead, and a command can take several passwords.
    private static readonly Lazy<TextReader> PipedInput = new(() => Utf8Reader(Console.OpenStandardInput()));

    /// <summary>
    /// Reads passwords as UTF-8, with or without a byte-order mark. Console.In would use the
    /// Windows console's legacy code page and keep the mark as part of the password.
    /// </summary>
    public static TextReader Utf8Reader(Stream stream) => new StreamReader(stream,
        new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true),
        detectEncodingFromByteOrderMarks: true);

    private static string FromConsole(string what, bool confirm)
    {
        if (Console.IsInputRedirected)
        {
            try
            {
                return PipedInput.Value.ReadLine()
                    ?? throw new ArgumentException($"No {what} on standard input.");
            }
            catch (System.Text.DecoderFallbackException)
            {
                throw new ArgumentException($"The {what} on standard input is not UTF-8 text. Use file:PATH instead.");
            }
        }

        string first = Prompt($"Enter {what}: ");
        if (confirm && Prompt($"Repeat {what}: ") != first)
            throw new ArgumentException("The passwords do not match.");
        return first;
    }

    // Prompts go to stderr so stdout stays usable for output.
    private static string Prompt(string text)
    {
        Console.Error.Write(text);
        var typed = new System.Text.StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace) { if (typed.Length > 0) typed.Length--; }
            else if (key.KeyChar != '\0' && !char.IsControl(key.KeyChar)) typed.Append(key.KeyChar);
        }
        Console.Error.WriteLine();
        return typed.ToString();
    }
}
