// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.IO;
using System.Linq;
using FluentAssertions;
using Org.BouncyCastle.Security;
using Soverance.Certifactory.Pq;
using Soverance.Certifactory.Scan;
using Xunit;

namespace Certifactory.Tests.Scan;

public class ScanRunnerTests
{
    private static string WritePemCert(string dir, string cn)
    {
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        var cert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, cn, "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: null));
        var bc = DotNetUtilities.FromX509Certificate(cert);
        var path = Path.Combine(dir, cn + ".pem");
        using var w = new StreamWriter(path);
        new Org.BouncyCastle.OpenSsl.PemWriter(w).WriteObject(bc);
        return path;
    }

    [Fact]
    public void Scans_a_directory_into_a_cbom_document()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        WritePemCert(dir, "runner-a");
        WritePemCert(dir, "runner-b");

        var opts = new ScanOptions(
            Paths: new[] { dir }, PfxPasswordFile: null, IncludeSystemStores: false,
            OutputPath: null, Summary: false);
        var result = ScanRunner.Run(opts, "HOST", "2026-07-27T00:00:00Z", "1.0.0");

        result.Document.Components.Count(c => c.CryptoProperties?.AssetType == "certificate").Should().Be(2);
        result.Document.SpecVersion.Should().Be("1.6");
    }

    [Fact]
    public void System_store_flag_scans_default_stores()
    {
        var opts = new ScanOptions(
            Paths: System.Array.Empty<string>(), PfxPasswordFile: null, IncludeSystemStores: true,
            OutputPath: null, Summary: false);

        // Store/dir contents differ by platform and host, so we only assert the
        // scan completes and produces a document, not a specific cert count.
        var result = ScanRunner.Run(opts, "HOST", "2026-07-27T00:00:00Z", "1.0.0");
        result.Document.Should().NotBeNull();
        result.Document.SpecVersion.Should().Be("1.6");
    }

    [Fact]
    public void Same_cert_in_two_file_formats_is_counted_once_with_warning()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        var cert = CertificateBuilder.BuildCertificate(new CertificateSpec(
            CertificatePurpose.RootCa, "dup-formats", "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: null));
        var bc = DotNetUtilities.FromX509Certificate(cert);
        // .pem
        using (var w = new StreamWriter(Path.Combine(dir, "c.pem")))
            new Org.BouncyCastle.OpenSsl.PemWriter(w).WriteObject(bc);
        // .der (raw DER of the same cert)
        File.WriteAllBytes(Path.Combine(dir, "c.der"), bc.GetEncoded());

        var opts = new ScanOptions(new[] { dir }, PfxPasswordFile: null, IncludeSystemStores: false, OutputPath: null, Summary: false);
        var result = ScanRunner.Run(opts, "HOST", "2026-07-27T00:00:00Z", "1.0.0");

        result.Document.Components.Count(c => c.CryptoProperties?.AssetType == "certificate").Should().Be(1);
        result.Document.Components.Select(c => c.BomRef).Should().OnlyHaveUniqueItems();
        result.Warnings.Should().Contain(w => w.Contains("counted once"));
    }

    [Fact]
    public void Hybrid_pfx_is_one_location_and_still_owned()
    {
        // A hybrid PFX holds its certificate under two key aliases (primary and "-alt").
        var dir = Directory.CreateTempSubdirectory().FullName;
        var signer = SignerFactory.Create(KnownAlgorithms.Hybrid);
        signer.GenerateKeyPair();
        var (_, pfxBytes) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "hybrid-once", "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: null));
        File.WriteAllBytes(Path.Combine(dir, "h.pfx"), pfxBytes);
        var pwFile = Path.Combine(Directory.CreateTempSubdirectory().FullName, "pw.txt");
        File.WriteAllText(pwFile, "Pass");

        var opts = new ScanOptions(new[] { dir }, PfxPasswordFile: pwFile, IncludeSystemStores: false, OutputPath: null, Summary: false);
        var result = ScanRunner.Run(opts, "HOST", "2026-07-27T00:00:00Z", "1.0.0");

        result.Warnings.Should().BeEmpty();
        var cert = result.Document.Components.Single(c => c.CryptoProperties?.AssetType == "certificate");
        cert.Properties!.Single(p => p.Name == "certifactory:certificate:custody").Value.Should().Be("owned-key");
    }

    [Fact]
    public void Intermediate_bundled_in_a_leaf_pfx_and_in_its_own_pfx_is_one_owned_intermediate_ca()
    {
        var caDir = Directory.CreateTempSubdirectory().FullName;
        var scanDir = Directory.CreateTempSubdirectory().FullName;

        var rootSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        rootSigner.GenerateKeyPair();
        var (_, rootPfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "scan-root", "Pass", rootSigner, ServerIp: null, EmailAddress: null, Issuer: null));
        var rootPath = Path.Combine(caDir, "root.pfx");
        File.WriteAllBytes(rootPath, rootPfx);
        var root = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12FromFile(rootPath, "Pass");

        var interSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        interSigner.GenerateKeyPair();
        var (_, interPfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.IntermediateCa, "scan-issuing", "Pass", interSigner, ServerIp: null, EmailAddress: null,
            Issuer: new IssuerInfo(root, Soverance.Certifactory.Common.LoadCaSigner(root, rootPath, "Pass"))));
        var interPath = Path.Combine(scanDir, "issuing.pfx");
        File.WriteAllBytes(interPath, interPfx);
        var inter = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12FromFile(interPath, "Pass");

        var leafSigner = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        leafSigner.GenerateKeyPair();
        var (_, leafPfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.Server, "scan-leaf", "Pass", leafSigner, ServerIp: "10.0.0.1", EmailAddress: null,
            Issuer: new IssuerInfo(inter, Soverance.Certifactory.Common.LoadCaSigner(inter, interPath, "Pass"))));
        File.WriteAllBytes(Path.Combine(scanDir, "a-leaf.pfx"), leafPfx);   // read before issuing.pfx

        var pwFile = Path.Combine(caDir, "pw.txt");
        File.WriteAllText(pwFile, "Pass");
        var result = ScanRunner.Run(
            new ScanOptions(new[] { scanDir }, pwFile, IncludeSystemStores: false, OutputPath: null, Summary: false),
            "HOST", "2026-12-01T00:00:00Z", "1.0.0");

        var certs = result.Document.Components.Where(c => c.CryptoProperties?.AssetType == "certificate").ToList();
        certs.Should().HaveCount(2);   // leaf + intermediate, deduped
        var interComp = certs.Single(c => c.Name == "CN=scan-issuing");
        string Prop(string n) => interComp.Properties!.Single(p => p.Name == n).Value;
        Prop("certifactory:certificate:role").Should().Be("intermediate-ca");
        Prop("certifactory:certificate:custody").Should().Be("owned-key");
    }

    [Theory]
    [InlineData("a.crt", "b.pfx")]   // public copy read first (alphabetical) — the old first-wins bug
    [InlineData("b.crt", "a.pfx")]   // keyed copy read first
    public void Public_crt_beside_keyed_pfx_reports_owned_key_custody(string crtName, string pfxName)
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        var (cert, pfxBytes) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.RootCa, "crt-and-pfx", "Pass", signer,
            ServerIp: null, EmailAddress: null, Issuer: null));
        File.WriteAllBytes(Path.Combine(dir, crtName), cert.RawData);
        File.WriteAllBytes(Path.Combine(dir, pfxName), pfxBytes);
        var pwFile = Path.Combine(Directory.CreateTempSubdirectory().FullName, "pw.txt");
        File.WriteAllText(pwFile, "Pass");

        var opts = new ScanOptions(new[] { dir }, PfxPasswordFile: pwFile, IncludeSystemStores: false, OutputPath: null, Summary: false);
        var result = ScanRunner.Run(opts, "HOST", "2026-12-01T00:00:00Z", "1.0.0");

        var certComp = result.Document.Components.Single(c => c.CryptoProperties?.AssetType == "certificate");
        certComp.Properties!.Single(p => p.Name == "certifactory:certificate:custody").Value.Should().Be("owned-key");
        result.Warnings.Should().Contain(w => w.Contains("counted once"));
    }
}
