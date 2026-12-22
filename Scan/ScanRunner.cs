// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan;

public record ScanOptions(
    IReadOnlyList<string> Paths,
    string? PfxPasswordFile,
    bool IncludeSystemStores,
    string? OutputPath,
    bool Summary);

public sealed class ScanResult
{
    public required CbomDocument Document { get; init; }
    public List<string> Warnings { get; init; } = new();

    /// <summary>Distinct certificates in the CBOM.</summary>
    public int CertificateCount { get; init; }

    /// <summary>True when an input was missing, unreadable or skipped.</summary>
    public bool HadFailures { get; init; }
}

/// <summary>
/// Orchestrates a scan: load certs from the given paths, inspect them, and build
/// a CBOM. Pure with respect to I/O side effects beyond reading the inputs — the
/// command layer owns writing output and printing the summary.
/// </summary>
public static class ScanRunner
{
    public static ScanResult Run(ScanOptions options, string hostName, string timestamp, string toolVersion)
    {
        var warnings = new List<string>();

        string? pfxPassword = null;
        if (options.PfxPasswordFile is not null)
        {
            if (File.Exists(options.PfxPasswordFile))
                pfxPassword = ReadPassword(options.PfxPasswordFile, warnings);
            else
                warnings.Add($"Password file not found: '{options.PfxPasswordFile}'. Encrypted keystores will be skipped.");
        }

        var loaded = new CertificateSourceResult();
        foreach (var path in options.Paths)
        {
            if (Directory.Exists(path))
                loaded.Merge(CertificateSource.LoadFromDirectory(path, pfxPassword));
            else if (File.Exists(path))
                loaded.Merge(CertificateSource.LoadFromPath(path, pfxPassword));
            else
                warnings.Add($"Path not found: '{path}'.");
        }

        if (options.IncludeSystemStores)
            loaded.Merge(CertificateStoreScanner.ScanDefault());

        warnings.AddRange(loaded.Warnings);

        var discovered = new List<DiscoveredCertificate>();
        foreach (var l in loaded.Certificates)
        {
            if (CertificateInspector.TryInspect(l.Cert, l.SourceDescription, l.HasPrivateKey, out var error) is { } d)
                discovered.Add(d);
            else
                warnings.Add($"Skipped a certificate in '{l.SourceDescription}': {error}");
        }
        bool hadFailures = warnings.Count > 0;

        // One line in total: the Windows user stores mirror the machine stores, so
        // --system-stores alone finds dozens of duplicates.
        var groups = discovered.GroupBy(d => d.Sha256Thumbprint).ToList();
        var duplicates = groups.Where(g => g.Count() > 1).ToList();
        if (duplicates.Count == 1)
            warnings.Add($"Certificate '{duplicates[0].First().SubjectName}' was found at {duplicates[0].Count()} locations; counted once.");
        else if (duplicates.Count > 1)
            warnings.Add($"{duplicates.Count} certificates were found at more than one location; each is counted once.");

        // Pass every copy through: CbomBuilder collapses duplicates itself and merges
        // their custody (a public .crt beside the keyed .pfx must still read owned-key).
        var doc = CbomBuilder.Build(discovered, hostName, timestamp, toolVersion);
        return new ScanResult
        {
            Document = doc, Warnings = warnings, CertificateCount = groups.Count, HadFailures = hadFailures
        };
    }

    // Only the line ending goes: spaces can be part of a password (CertificateSource
    // retries without them).
    private static string? ReadPassword(string path, List<string> warnings)
    {
        try
        {
            return File.ReadAllText(path).TrimEnd('\r', '\n');
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            warnings.Add($"Could not read password file '{path}': {ex.Message} Encrypted keystores will be skipped.");
            return null;
        }
    }
}
