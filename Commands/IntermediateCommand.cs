// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;
using System.Security.Cryptography.X509Certificates;

public static class IntermediateCommand
{
    public static Command Build()
    {
        var nameArg = new Argument<string>("certificateName") { Description = "CN for the intermediate CA." };
        var passArg = new Argument<string>("certificatePassword") { Description = "Password to secure the PFX." };
        var caArg = new Argument<string>("rootCA") { Description = "Path to the issuing root CA PFX." };
        var caPassArg = new Argument<string>("rootCAPassword") { Description = "Password for the root CA PFX." };
        var dirArg = new Argument<string>("exportDirectory") { Description = "Directory where the PFX will be written." };

        var algoOpt = new Option<string>("--algorithm")
        {
            Description = $"Signing algorithm for the intermediate's own key. Supported: {string.Join(", ", Pq.SignerFactory.SupportedAlgorithms)}. Default: {Pq.KnownAlgorithms.Rsa4096}. (The root's algorithm is detected from the loaded PFX.)",
            DefaultValueFactory = _ => Pq.KnownAlgorithms.Rsa4096,
        };

        var cmd = new Command("intermediate",
            "Generate an intermediate (issuing) CA certificate signed by a root CA. " +
            "Two-tier only: the intermediate can issue server / S/MIME / code-signing certificates, not further CAs.");
        cmd.Add(nameArg);
        cmd.Add(passArg);
        cmd.Add(caArg);
        cmd.Add(caPassArg);
        cmd.Add(dirArg);
        cmd.Add(algoOpt);

        cmd.SetAction(parseResult =>
        {
            var name = parseResult.GetValue(nameArg)!;
            var pwd = parseResult.GetValue(passArg)!;
            var ca = parseResult.GetValue(caArg)!;
            var caPwd = parseResult.GetValue(caPassArg)!;
            var dir = parseResult.GetValue(dirArg)!;
            var algo = parseResult.GetValue(algoOpt)!;

            Common.EnsureDirectoryExists(dir);

            var caCert = new X509Certificate2(ca, caPwd,
                X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable);
            var caSigner = Common.LoadCaSigner(caCert, ca, caPwd);

            var signer = Pq.SignerFactory.Create(algo);
            signer.GenerateKeyPair();
            var (cert, pfxBytes) = Pq.CertificateBuilder.BuildCertificateWithPfx(new Pq.CertificateSpec(
                Pq.CertificatePurpose.IntermediateCa, name, pwd, signer,
                ServerIp: null,
                EmailAddress: null,
                Issuer: new Pq.IssuerInfo(caCert, caSigner)));

            Console.WriteLine($"Algorithm = {algo}");
            Console.WriteLine("Certificate Thumbprint = " + cert.Thumbprint);
            string path = Path.Combine(dir, name + ".pfx");
            File.WriteAllBytes(path, pfxBytes);
            Console.WriteLine("Certificate exported to " + path);
        });

        return cmd;
    }
}
