// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Soverance.Certifactory;
using Soverance.Certifactory.Pq;
using Xunit;

namespace Certifactory.Tests;

/// <summary>`export` PFX → PEM, including the full-chain file servers like nginx expect.</summary>
public class ExportTests
{
    private static (string Path, X509Certificate2 Cert) WriteCa(CertificatePurpose purpose, string name, (X509Certificate2 Cert, string Path)? issuer)
    {
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        IssuerInfo? issuerInfo = issuer is { } i ? new IssuerInfo(i.Cert, Common.LoadCaSigner(i.Cert, i.Path, "Pass")) : null;
        var (_, pfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            purpose, name, "Pass", signer, ServerIp: purpose == CertificatePurpose.Server ? "10.0.0.2" : null,
            EmailAddress: null, Issuer: issuerInfo));
        var path = Path.Combine(Directory.CreateTempSubdirectory().FullName, name + ".pfx");
        File.WriteAllBytes(path, pfx);
        return (path, new X509Certificate2(path, "Pass"));
    }

    private static List<X509Certificate2> PemCerts(string path)
    {
        var col = new X509Certificate2Collection();
        col.ImportFromPemFile(path);
        return col.Cast<X509Certificate2>().ToList();
    }

    [Fact]
    public void Leaf_from_intermediate_exports_fullchain_leaf_then_intermediate()
    {
        var root = WriteCa(CertificatePurpose.RootCa, "exp-root", null);
        var inter = WriteCa(CertificatePurpose.IntermediateCa, "exp-issuing", (root.Cert, root.Path));
        var leaf = WriteCa(CertificatePurpose.Server, "exp.example.com", (inter.Cert, inter.Path));

        var outDir = Directory.CreateTempSubdirectory().FullName;
        Cryptography.exportCertificatePem(leaf.Path, "Pass", outDir);

        var chain = PemCerts(Path.Combine(outDir, "exp.example.com.fullchain.pem"));
        chain.Select(c => c.Subject).Should().Equal("CN=exp.example.com", "CN=exp-issuing");   // order matters for nginx

        // Existing outputs are unchanged: leaf-only cert files + the private key.
        PemCerts(Path.Combine(outDir, "exp.example.com.crt.pem")).Should().ContainSingle();
        File.Exists(Path.Combine(outDir, "exp.example.com.cer")).Should().BeTrue();
        File.ReadAllText(Path.Combine(outDir, "exp.example.com.key.pem")).Should().Contain("PRIVATE KEY");
    }

    [Fact]
    public void Leaf_from_root_exports_fullchain_with_leaf_only()
    {
        var root = WriteCa(CertificatePurpose.RootCa, "exp-root2", null);
        var leaf = WriteCa(CertificatePurpose.Server, "exp2.example.com", (root.Cert, root.Path));

        var outDir = Directory.CreateTempSubdirectory().FullName;
        Cryptography.exportCertificatePem(leaf.Path, "Pass", outDir);

        PemCerts(Path.Combine(outDir, "exp2.example.com.fullchain.pem"))
            .Select(c => c.Subject).Should().Equal("CN=exp2.example.com");   // roots are never part of a full chain
    }
}
