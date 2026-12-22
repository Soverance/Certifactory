// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;

/// <summary>Arguments, checks and output shared by the commands that create certificates.</summary>
public static class IssueSupport
{
    public static Argument<string> PasswordArgument(string name, string description) =>
        new(name) { Description = $"{description} {PasswordInput.Help}" };

    /// <summary>The `--algorithm` option; null when omitted (see <see cref="DefaultAlgorithm"/>).</summary>
    public static Option<string?> AlgorithmOption(bool selfSigned = false)
    {
        var option = new Option<string?>("--algorithm")
        {
            Description = $"Algorithm for the new certificate's key: {string.Join(", ", Pq.SignerFactory.SupportedAlgorithms)}. " +
                (selfSigned ? $"Default: {DefaultAlgorithm(null)}." : "Default: whatever suits the issuing CA."),
        };
        option.AcceptOnlyFromAmong(Pq.SignerFactory.SupportedAlgorithms.ToArray());
        return option;
    }

    /// <summary>
    /// The algorithm to use when none is given: post-quantum wherever that can help. A root is
    /// hybrid, so clients that know only RSA still accept it. Anything else suits its issuer:
    /// a client that accepts an ML-DSA or SLH-DSA CA can use an ML-DSA certificate, while no
    /// certificate from a classical CA is quantum-safe, so there compatibility decides.
    /// </summary>
    public static string DefaultAlgorithm(Pq.IPqSigner? issuer) => issuer switch
    {
        null or Pq.HybridSigner => Pq.KnownAlgorithms.Hybrid,
        Pq.RsaSigner => Pq.KnownAlgorithms.Rsa4096,
        Pq.EcdsaP384Signer => Pq.KnownAlgorithms.EcdsaP384,
        _ => Pq.KnownAlgorithms.MlDsa87
    };

    /// <summary>True for an algorithm whose keys can only sign, never receive encrypted data.</summary>
    public static bool IsSignatureOnly(string algorithm) => algorithm
        is Pq.KnownAlgorithms.MlDsa65 or Pq.KnownAlgorithms.MlDsa87 or Pq.KnownAlgorithms.SlhDsa256s;

    /// <summary>
    /// The PFX path for a new certificate; throws if it exists and overwriting isn't allowed.
    /// Replacing the issuing CA is never allowed: that would destroy the only copy of its key.
    /// </summary>
    public static string OutputPath(string directory, string certificateName, bool force, string? issuerPath = null)
    {
        if (string.IsNullOrWhiteSpace(certificateName))
            throw new ArgumentException("The certificate name must not be empty.");
        var path = Path.Combine(directory, OutputFiles.SafeName(certificateName) + ".pfx");
        OutputFiles.EnsureWritable(force, path);
        if (issuerPath is not null && File.Exists(path) && SameFile(path, issuerPath))
            throw new IOException($"'{path}' is the issuing CA itself. Choose another name or directory.");
        return path;
    }

    // A path can differ only by case (where the file system ignores it) or go through a link.
    private static bool SameFile(string a, string b) =>
        string.Equals(RealPath(a), RealPath(b),
            OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase);

    private static string RealPath(string path)
    {
        var file = File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(file)!;
        return Path.Combine(Directory.ResolveLinkTarget(directory, returnFinalTarget: true)?.FullName ?? directory,
            Path.GetFileName(file));
    }

    /// <summary>
    /// Loads the issuing CA, refuses one that can't sign this kind of certificate, and settles
    /// the new certificate's algorithm.
    /// </summary>
    /// <param name="requested">The `--algorithm` value, or null to suit the CA.</param>
    public static (Pq.IssuerInfo Issuer, string Algorithm) LoadIssuer(
        string caPath, string caPassword, Pq.CertificatePurpose purpose, string? requested)
    {
        var caCert = Pq.PfxExporter.LoadCertificate(caPath, caPassword);   // public cert only; keys come from BouncyCastle
        var issuer = new Pq.IssuerInfo(caCert, Common.LoadCaSigner(caCert, caPath, caPassword));
        var algorithm = requested ?? DefaultAlgorithm(issuer.Signer);
        Pq.CertificateBuilder.ValidateIssuer(purpose, issuer, algorithm == Pq.KnownAlgorithms.Hybrid);
        if (requested is null && issuer.Signer is Pq.RsaSigner or Pq.EcdsaP384Signer)
            Console.Error.WriteLine(
                $"note: the issuing CA is classical, so this certificate ({algorithm}) is not quantum-safe. " +
                $"Issue it from a {Pq.KnownAlgorithms.Hybrid} or {Pq.KnownAlgorithms.MlDsa87} CA to change that.");
        return (issuer, algorithm);
    }

    /// <summary>Generates the key, builds the certificate and writes the PFX.</summary>
    /// <param name="spec">Builds the certificate spec around the newly generated key.</param>
    /// <param name="details">Extra lines to print after the algorithm.</param>
    public static void Issue(
        string algorithm, string path, bool force, Func<Pq.IPqSigner, Pq.CertificateSpec> spec, params string[] details)
    {
        var signer = Pq.SignerFactory.Create(algorithm);
        signer.GenerateKeyPair();
        var request = spec(signer);
        if (Pq.Pkcs12Writer.WindowsRejects(request.Password))
            Console.Error.WriteLine("warning: Windows and .NET can't open a PFX with this password, because of where its " +
                                    "emoji or other rare character falls. Another password length avoids that.");
        var (cert, pfxBytes) = Pq.CertificateBuilder.BuildCertificateWithPfx(request);

        Common.EnsureDirectoryExists(Path.GetDirectoryName(Path.GetFullPath(path))!);
        Console.WriteLine($"Algorithm = {algorithm}");
        foreach (var line in details) Console.WriteLine(line);
        Console.WriteLine("Certificate Thumbprint = " + cert.Thumbprint);
        OutputFiles.Write(path, pfxBytes, force);
        Console.WriteLine("Certificate exported to " + path);
    }
}
