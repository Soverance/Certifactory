// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;

public static class IntermediateCommand
{
    public static Command Build()
    {
        var nameArg = new Argument<string>("certificateName") { Description = "CN for the intermediate CA." };
        var passArg = IssueSupport.PasswordArgument("certificatePassword", "Password to secure the PFX.");
        var caArg = new Argument<string>("rootCA") { Description = "Path to the issuing root CA PFX." };
        var caPassArg = IssueSupport.PasswordArgument("rootCAPassword", "Password for the root CA PFX.");
        var dirArg = new Argument<string>("exportDirectory") { Description = "Directory where the PFX will be written." };

        var algoOpt = IssueSupport.AlgorithmOption();
        var forceOpt = OutputFiles.ForceOption();

        var cmd = new Command("intermediate",
            "Generate an intermediate (issuing) CA certificate signed by a root CA. " +
            "Two-tier only: the intermediate can issue server / S/MIME / code-signing certificates, not further CAs.");
        cmd.Add(nameArg);
        cmd.Add(passArg);
        cmd.Add(caArg);
        cmd.Add(caPassArg);
        cmd.Add(dirArg);
        cmd.Add(algoOpt);
        cmd.Add(forceOpt);

        cmd.SetAction(parseResult =>
        {
            var name = parseResult.GetValue(nameArg)!;
            var force = parseResult.GetValue(forceOpt);

            var path = IssueSupport.OutputPath(
                parseResult.GetValue(dirArg)!, name, force, issuerPath: parseResult.GetValue(caArg)!);
            var pwd = PasswordInput.Resolve(parseResult.GetValue(passArg)!, "new certificate's password", isNew: true);
            var caPwd = PasswordInput.Resolve(parseResult.GetValue(caPassArg)!, "issuing CA's password");
            var (issuer, algo) = IssueSupport.LoadIssuer(
                parseResult.GetValue(caArg)!, caPwd, Pq.CertificatePurpose.IntermediateCa, parseResult.GetValue(algoOpt));

            IssueSupport.Issue(algo, path, force, signer => new Pq.CertificateSpec(
                Pq.CertificatePurpose.IntermediateCa, name, pwd, signer,
                ServerIp: null,
                EmailAddress: null,
                Issuer: issuer));
        });

        return cmd;
    }
}
