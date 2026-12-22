// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan;

using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using BcX509 = Org.BouncyCastle.X509.X509Certificate;

/// <summary>One certificate loaded from a source, with a human-readable provenance string.</summary>
public record LoadedCertificate(BcX509 Cert, string SourceDescription, bool HasPrivateKey = false);

/// <summary>Result of loading one path/directory: the certs found plus non-fatal warnings.</summary>
public sealed class CertificateSourceResult
{
    public List<LoadedCertificate> Certificates { get; } = new();
    public List<string> Warnings { get; } = new();

    public void Merge(CertificateSourceResult other)
    {
        Certificates.AddRange(other.Certificates);
        Warnings.AddRange(other.Warnings);
    }
}

/// <summary>
/// Loads BouncyCastle certificates from files. Read-only: never returns private
/// keys. Anything that can't be read (an encrypted PKCS#12 without a password, a
/// malformed file, a folder without permission) is skipped with a warning, never a
/// throw (honors the offline, never-prompt scan contract).
/// </summary>
public static class CertificateSource
{
    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
        { ".pem", ".crt", ".cer", ".der", ".pfx", ".p12", ".p7b", ".p7c" };

    private static readonly HashSet<string> CertificateLabels = new()
        { "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE" };

    private static readonly HashSet<string> BundleLabels = new()
        { "PKCS7", "PKCS #7 SIGNED DATA", "CMS" };

    public static CertificateSourceResult LoadFromPath(string path, string? pfxPassword)
    {
        var result = new CertificateSourceResult();
        var ext = Path.GetExtension(path).ToLowerInvariant();
        try
        {
            switch (ext)
            {
                case ".pfx":
                case ".p12":
                    LoadPkcs12(path, pfxPassword, result);
                    break;
                default:
                    LoadPemOrDer(path, result);
                    break;
            }
        }
        catch (Exception ex)
        {
            result.Warnings.Add($"Failed to read '{path}': {FirstLine(ex)}");
        }
        return result;
    }

    public static CertificateSourceResult LoadFromDirectory(string dir, string? pfxPassword)
    {
        var result = new CertificateSourceResult();
        var visited = new HashSet<string>(
            OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        Walk(dir, Path.GetFullPath(dir), pfxPassword, visited, result);
        return result;
    }

    /// <summary>
    /// Loads a folder and its subfolders. Links to folders are followed, but each real
    /// folder is entered once, so a link back to a parent can't loop. A folder that can't
    /// be listed is reported and skipped.
    /// </summary>
    private static void Walk(
        string dir, string realDir, string? pfxPassword, HashSet<string> visited, CertificateSourceResult result)
    {
        string[] files, subdirs;
        try
        {
            realDir = Directory.ResolveLinkTarget(dir, returnFinalTarget: true)?.FullName ?? realDir;
            if (!visited.Add(Path.TrimEndingDirectorySeparator(realDir))) return;
            files = Directory.GetFiles(dir);
            subdirs = Directory.GetDirectories(dir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            result.Warnings.Add($"Skipped folder '{dir}': {FirstLine(ex)}");
            return;
        }

        foreach (var file in files.Where(f => Extensions.Contains(Path.GetExtension(f))))
            result.Merge(LoadFromPath(file, pfxPassword));
        foreach (var sub in subdirs)
            Walk(sub, Path.Combine(realDir, Path.GetFileName(sub)), pfxPassword, visited, result);
    }

    private static void LoadPkcs12(string path, string? password, CertificateSourceResult result)
    {
        if (password is null)
        {
            result.Warnings.Add(
                $"Skipped encrypted keystore '{path}': no password supplied (pass --pfx-password-file to inventory it).");
            return;
        }
        // Spaces around a password can be part of it, or stray ones in the password file:
        // try it as given, then trimmed.
        var bytes = File.ReadAllBytes(path);
        var store = TryOpen(bytes, password) ?? (password.Trim() != password ? TryOpen(bytes, password.Trim()) : null);
        if (store is null)
        {
            result.Warnings.Add($"Skipped keystore '{path}': password did not decrypt it.");
            return;
        }
        foreach (string alias in store.Aliases)
        {
            var entry = store.GetCertificate(alias);
            if (entry?.Certificate is not null)
                AddOncePerFile(result, new LoadedCertificate(
                    entry.Certificate, $"{path}#{alias}", store.IsKeyEntry(alias)));
        }
    }

    private static Pkcs12Store? TryOpen(byte[] pfx, string password)
    {
        try
        {
            return Pq.Pkcs12Password.Load(pfx, password);
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// Adds a certificate unless this file already yielded it. One file can hold the same
    /// certificate more than once (a hybrid PFX stores it under both its primary and its
    /// "-alt" key alias), which is still one location. A key on any copy counts.
    /// </summary>
    private static void AddOncePerFile(CertificateSourceResult result, LoadedCertificate loaded)
    {
        int i = result.Certificates.FindIndex(c => c.Cert.Equals(loaded.Cert));
        if (i < 0)
            result.Certificates.Add(loaded);
        else if (loaded.HasPrivateKey && !result.Certificates[i].HasPrivateKey)
            result.Certificates[i] = loaded;
    }

    private static void LoadPemOrDer(string path, CertificateSourceResult result)
    {
        var text = File.ReadAllText(path);
        if (text.Contains("-----BEGIN "))
            LoadPem(path, text, result);
        else
        {
            var bytes = File.ReadAllBytes(path);
            ReadAll(bytes, path, hasKey: false, result);
            if (result.Certificates.Count == 0)
                result.Warnings.Add(bytes.Length == 0
                    ? $"'{path}' is empty."
                    : $"'{path}' holds no certificate in PEM, DER or PKCS#7 form.");
        }
    }

    /// <summary>
    /// Reads the certificate and PKCS#7 blocks of a PEM file. Each block stands alone, so a
    /// malformed one is reported without losing the rest. Private keys are noted, never
    /// parsed: an encrypted key must not hide the certificates beside it.
    /// </summary>
    private static void LoadPem(string path, string text, CertificateSourceResult result)
    {
        bool hasKey = text.Contains("PRIVATE KEY-----");
        string? label = null;
        var body = new System.Text.StringBuilder();

        void Malformed(string reason) =>
            result.Warnings.Add($"Skipped a malformed {label} block in '{path}': {reason}");
        void WarnIfCutOff()
        {
            if (label is not null && (CertificateLabels.Contains(label) || BundleLabels.Contains(label)))
                Malformed("it has no END line.");
        }

        foreach (var raw in text.ReplaceLineEndings("\n").Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("-----BEGIN ") && line.EndsWith("-----"))
            {
                WarnIfCutOff();
                label = line["-----BEGIN ".Length..^"-----".Length];
                body.Clear();
            }
            else if (line.StartsWith("-----END "))
            {
                try
                {
                    if (label is not null && CertificateLabels.Contains(label))
                        // One certificate; TRUSTED CERTIFICATE appends trust settings to it.
                        AddOncePerFile(result, new LoadedCertificate(
                            new X509CertificateParser().ReadCertificate(Convert.FromBase64String(body.ToString()))
                                ?? throw new InvalidDataException("it holds no certificate."),
                            path, hasKey));
                    else if (label is not null && BundleLabels.Contains(label))
                        ReadAll(Convert.FromBase64String(body.ToString()), path, hasKey, result);
                }
                catch (Exception ex)
                {
                    Malformed(FirstLine(ex));
                }
                label = null;
            }
            else if (label is not null)
            {
                body.Append(line);
            }
        }
        WarnIfCutOff();
    }

    /// <summary>Reads every certificate in DER data: a certificate, or a PKCS#7 bundle.</summary>
    private static void ReadAll(byte[] der, string path, bool hasKey, CertificateSourceResult result)
    {
        var parser = new X509CertificateParser();
        using var stream = new MemoryStream(der);
        while (parser.ReadCertificate(stream) is { } cert)
            AddOncePerFile(result, new LoadedCertificate(cert, path, hasKey));
    }

    // Some BouncyCastle messages carry a whole stack trace.
    private static string FirstLine(Exception ex) => ex.Message.Split('\n')[0].TrimEnd();
}
