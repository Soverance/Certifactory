// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.IO;
using System.Linq;
using FluentAssertions;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Collections;
using Soverance.Certifactory.Commands;
using Soverance.Certifactory.Pq;
using Soverance.Certifactory.Scan;
using Xunit;
using BcX509 = Org.BouncyCastle.X509.X509Certificate;

namespace Certifactory.Tests.Scan;

/// <summary>What `scan` does with awkward inputs: mixed or damaged files, bundles, unreadable folders.</summary>
public class ScanInputTests
{
    // An encrypted key BouncyCastle's PEM reader throws on when it has no password.
    private const string EncryptedKey =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBvTBXBgkqhkiG9w0BBQ0wSjAp\n-----END ENCRYPTED PRIVATE KEY-----\n";

    private static string TempDir() => Directory.CreateTempSubdirectory().FullName;

    private static (BcX509 Cert, byte[] Pfx) Make(string cn, string password = "Pass")
    {
        var signer = SignerFactory.Create(KnownAlgorithms.MlDsa65);   // fast key generation
        signer.GenerateKeyPair();
        var (cert, pfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, cn, password, signer, ServerIp: null, EmailAddress: null, Issuer: null));
        return (DotNetUtilities.FromX509Certificate(cert), pfx);
    }

    [Fact]
    public void A_pem_file_with_old_mac_line_endings_is_read()
    {
        var path = Path.Combine(TempDir(), "cr.pem");
        File.WriteAllText(path, Pem("CERTIFICATE", Make("cr").Cert.GetEncoded()).ReplaceLineEndings("\r"));
        CertificateSource.LoadFromPath(path, null).Certificates.Should().ContainSingle();
    }

    [Theory]
    [InlineData("junk.der", "not a certificate", "*holds no certificate*")]
    [InlineData("empty.cer", "", "*is empty*")]
    public void A_certificate_file_without_a_certificate_is_reported(string name, string content, string expected)
    {
        var path = Path.Combine(TempDir(), name);
        File.WriteAllText(path, content);
        CertificateSource.LoadFromPath(path, null).Warnings.Should().ContainSingle().Which.Should().Match(expected);
    }

    private static string Pem(string label, byte[] der) =>
        $"-----BEGIN {label}-----\n{Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks)}\n-----END {label}-----\n";

    private static byte[] Bundle(params BcX509[] certs)
    {
        var gen = new CmsSignedDataGenerator();
        gen.AddCertificates(CollectionUtilities.CreateStore(certs));
        return gen.Generate(new CmsProcessableByteArray(Array.Empty<byte>()), false).GetEncoded();
    }

    private static CertificateSourceResult LoadText(string name, string content)
    {
        var path = Path.Combine(TempDir(), name);
        File.WriteAllText(path, content);
        return CertificateSource.LoadFromPath(path, null);
    }

    private static (int Exit, string Out, string Err) Scan(params string[] args)
    {
        var (stdout, stderr) = (Console.Out, Console.Error);
        var (o, e) = (new StringWriter(), new StringWriter());
        Console.SetOut(o);
        Console.SetError(e);
        try { return (ScanCommand.Build().Parse(args).Invoke(), o.ToString(), e.ToString()); }
        finally { Console.SetOut(stdout); Console.SetError(stderr); }
    }

    [Fact]
    public void Encrypted_key_before_the_certificate_does_not_hide_it()
    {
        var result = LoadText("k.pem", EncryptedKey + Pem("CERTIFICATE", Make("after-key").Cert.GetEncoded()));
        result.Warnings.Should().BeEmpty();
        result.Certificates.Should().ContainSingle().Which.HasPrivateKey.Should().BeTrue();
    }

    [Fact]
    public void Damaged_blocks_are_reported_without_losing_the_others()
    {
        var good = Pem("CERTIFICATE", Make("survivor").Cert.GetEncoded());
        var result = LoadText("mixed.pem",
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n" +
            "-----BEGIN CERTIFICATE-----\nMIIB\n" +   // cut off: no END line
            good +
            Pem("CERTIFICATE", new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 }));

        result.Certificates.Should().ContainSingle();
        result.Warnings.Should().HaveCount(3).And.OnlyContain(w => w.Contains("mixed.pem") && !w.Contains('\n'));
    }

    [Theory]
    [InlineData("X509 CERTIFICATE")]
    [InlineData("TRUSTED CERTIFICATE")]
    public void Alternative_certificate_labels_are_read(string label)
    {
        // OpenSSL appends trust settings (another SEQUENCE) to a trusted certificate.
        var der = Make("labelled").Cert.GetEncoded().Concat(new byte[] { 0x30, 0x00 }).ToArray();
        LoadText("t.pem", Pem(label, der)).Certificates.Should().ContainSingle();
    }

    [Fact]
    public void Pkcs7_bundles_are_read_as_pem_and_der()
    {
        var dir = TempDir();
        var der = Bundle(Make("p7-a").Cert, Make("p7-b").Cert);
        File.WriteAllBytes(Path.Combine(dir, "der.p7b"), der);
        File.WriteAllText(Path.Combine(dir, "pem.P7C"), Pem("PKCS7", der));   // extension case is ignored

        var result = CertificateSource.LoadFromDirectory(dir, null);
        result.Warnings.Should().BeEmpty();
        result.Certificates.Should().HaveCount(4);
        result.Certificates.Should().OnlyContain(c => !c.HasPrivateKey);
    }

    [Theory]
    [InlineData(" Pass ", " Pass \r\n")]   // the spaces belong to the password
    [InlineData("Pass", " Pass \n")]        // stray spaces in the file
    public void Password_file_spaces_work_either_way(string password, string fileContent)
    {
        var dir = TempDir();
        File.WriteAllBytes(Path.Combine(dir, "s.pfx"), Make("spaces", password).Pfx);
        var pwFile = Path.Combine(TempDir(), "pw.txt");
        File.WriteAllText(pwFile, fileContent);

        var result = ScanRunner.Run(new ScanOptions(new[] { dir }, pwFile, false, null, false), "H", "2026-12-22T00:00:00Z", "1.0.0");
        result.Warnings.Should().BeEmpty();
        result.CertificateCount.Should().Be(1);
    }

    [Fact]
    public void Several_duplicates_give_one_warning_with_the_count()
    {
        var dir = TempDir();
        foreach (var cn in new[] { "dup-a", "dup-b" })
        {
            var der = Make(cn).Cert.GetEncoded();
            File.WriteAllBytes(Path.Combine(dir, cn + ".der"), der);
            File.WriteAllText(Path.Combine(dir, cn + ".pem"), Pem("CERTIFICATE", der));
        }
        var result = ScanRunner.Run(new ScanOptions(new[] { dir }, null, false, null, false), "H", "2026-12-22T00:00:00Z", "1.0.0");
        result.Warnings.Should().ContainSingle().Which.Should().StartWith("2 certificates").And.Contain("counted once");
        result.HadFailures.Should().BeFalse();
    }

    [Fact]
    public void Unreadable_folder_is_skipped_and_the_scan_continues()
    {
        var dir = TempDir();
        var locked = Directory.CreateDirectory(Path.Combine(dir, "a-locked"));
        File.WriteAllText(Path.Combine(Directory.CreateDirectory(Path.Combine(dir, "b")).FullName, "ok.pem"),
            Pem("CERTIFICATE", Make("reachable").Cert.GetEncoded()));

        using var restore = DenyListing(locked);
        if (restore is null) return;   // e.g. root on Linux, which can read everything

        var result = CertificateSource.LoadFromDirectory(dir, null);
        result.Certificates.Should().ContainSingle();
        result.Warnings.Should().ContainSingle().Which.Should().Contain("a-locked");
    }

    [Fact]
    public void Link_to_a_parent_folder_does_not_loop()
    {
        var dir = TempDir();
        File.WriteAllText(Path.Combine(dir, "once.pem"), Pem("CERTIFICATE", Make("once").Cert.GetEncoded()));
        if (!TryLinkFolder(Path.Combine(dir, "loop"), dir)) return;

        // A linked folder elsewhere is still followed.
        var other = TempDir();
        File.WriteAllText(Path.Combine(other, "linked.pem"), Pem("CERTIFICATE", Make("linked").Cert.GetEncoded()));
        TryLinkFolder(Path.Combine(dir, "other"), other).Should().BeTrue();

        var result = CertificateSource.LoadFromDirectory(dir, null);
        result.Warnings.Should().BeEmpty();
        result.Certificates.Should().HaveCount(2);
    }

    [Fact]
    public void Exit_code_says_whether_anything_could_be_scanned()
    {
        var empty = TempDir();
        var skipped = TempDir();
        File.WriteAllBytes(Path.Combine(skipped, "s.pfx"), Make("skipped").Pfx);
        var good = TempDir();
        File.WriteAllText(Path.Combine(good, "g.pem"), Pem("CERTIFICATE", Make("good").Cert.GetEncoded()));

        var nothing = Scan();
        nothing.Exit.Should().Be(1);
        nothing.Out.Should().BeEmpty();
        nothing.Err.Should().Contain("--system-stores");

        Scan(Path.Combine(empty, "missing")).Exit.Should().Be(1);
        Scan(skipped).Exit.Should().Be(1);
        Scan(good, Path.Combine(empty, "missing")).Exit.Should().Be(0);

        var none = Scan(empty);
        none.Exit.Should().Be(0);
        none.Err.Should().Contain("no certificates found");
        none.Out.Should().Contain("CycloneDX");
    }

    // Junctions need no elevation on Windows; symbolic links do.
    private static bool TryLinkFolder(string link, string target)
    {
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(link, target);
            return true;
        }
        return Run("cmd", $"/c mklink /J \"{link}\" \"{target}\"") == 0;
    }

    private static IDisposable? DenyListing(DirectoryInfo dir)
    {
        if (OperatingSystem.IsWindows())
        {
            string who = $"{Environment.UserDomainName}\\{Environment.UserName}";
            if (Run("icacls", $"\"{dir.FullName}\" /deny \"{who}:(RD)\"") != 0) return null;
            return new Undo(() => Run("icacls", $"\"{dir.FullName}\" /remove:d \"{who}\""));
        }
        dir.UnixFileMode = UnixFileMode.None;
        var undo = new Undo(() =>
        {
            if (!OperatingSystem.IsWindows())
                dir.UnixFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        });
        try { dir.GetFiles(); }
        catch (UnauthorizedAccessException) { return undo; }
        undo.Dispose();
        return null;
    }

    private static int Run(string exe, string args)
    {
        using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exe, args)
        { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false })!;
        p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return p.ExitCode;
    }

    private sealed class Undo(Action action) : IDisposable
    {
        public void Dispose() => action();
    }
}
