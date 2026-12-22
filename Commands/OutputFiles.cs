// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;

/// <summary>Writes key-bearing output files without silently destroying existing ones.</summary>
public static class OutputFiles
{
    // The Windows set, applied on every platform so a name maps to the same file everywhere.
    private static readonly char[] InvalidNameChars = { '<', '>', ':', '"', '/', '\\', '|', '?', '*' };

    // Windows opens a device instead of a file for these, whatever the extension.
    private static readonly System.Text.RegularExpressions.Regex DeviceName = new(
        @"\A(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])[ ]*(\.|\z)", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    public static Option<bool> ForceOption() => new("--force")
    {
        Description = "Overwrite existing output files. Without it, a file that already exists is an error."
    };

    /// <summary>
    /// Turns a certificate or key name into a file name (no extension): a leading "*." becomes
    /// "_wildcard.", any other character not allowed in file names becomes "_", and a Windows
    /// device name gets a leading "_".
    /// </summary>
    public static string SafeName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name is "." or "..")
            throw new ArgumentException($"'{name}' can't be used as a file name.");
        if (name.StartsWith("*.", StringComparison.Ordinal))
            name = "_wildcard." + name[2..];
        name = new string(name.Select(c => c < ' ' || InvalidNameChars.Contains(c) ? '_' : c).ToArray());
        return DeviceName.IsMatch(name) ? "_" + name : name;
    }

    /// <summary>
    /// Throws if any path exists and <paramref name="force"/> is false, or can't be a file at
    /// all. Call before doing slow or irreversible work, so nothing is generated and then refused.
    /// </summary>
    public static void EnsureWritable(bool force, params string[] paths)
    {
        foreach (var path in paths)
        {
            if (Directory.Exists(path)) throw new IOException($"'{path}' is a folder.");
            // The limit on every common file system: characters on Windows, bytes elsewhere.
            var name = Path.GetFileName(path);
            if ((OperatingSystem.IsWindows() ? name.Length : System.Text.Encoding.UTF8.GetByteCount(name)) > 255)
                throw new IOException($"The name is too long for a file: '{name[..40]}...'.");
        }
        if (force) return;
        var existing = paths.Where(File.Exists).ToList();
        if (existing.Count > 0)
            throw new IOException(
                $"{string.Join(", ", existing.Select(p => $"'{p}'"))} already exists. " +
                "Use --force to overwrite, or choose another name or directory.");
    }

    /// <summary>
    /// Writes a file, refusing to replace one unless <paramref name="force"/> is set. On Linux
    /// and macOS a secret file is readable by its owner only, from the moment it exists; pass
    /// <paramref name="secret"/> false for public material (certificates, public keys).
    /// </summary>
    public static void Write(string path, byte[] content, bool force, bool secret = true)
    {
        EnsureWritable(force, path);
        var options = new FileStreamOptions
        {
            Mode = force ? FileMode.Create : FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None
        };
        if (secret && !OperatingSystem.IsWindows())
        {
            const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            options.UnixCreateMode = ownerOnly;
            // The create mode is ignored for a file that already exists.
            if (File.Exists(path)) File.SetUnixFileMode(path, ownerOnly);
        }
        using var fs = new FileStream(path, options);
        fs.Write(content);
    }
}
