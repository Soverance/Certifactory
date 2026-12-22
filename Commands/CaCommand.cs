// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;

public static class CaCommand
{
    public static Command Build()
    {
        var nameArg = new Argument<string>("certificateName") { Description = "CN for the root CA." };
        var passArg = IssueSupport.PasswordArgument("certificatePassword", "Password to secure the PFX.");
        var dirArg = new Argument<string>("exportDirectory") { Description = "Directory where the PFX will be written." };

        var algoOpt = IssueSupport.AlgorithmOption(selfSigned: true);
        var forceOpt = OutputFiles.ForceOption();

        var cmd = new Command("ca", "Generate a self-signed root CA certificate.");
        cmd.Add(nameArg);
        cmd.Add(passArg);
        cmd.Add(dirArg);
        cmd.Add(algoOpt);
        cmd.Add(forceOpt);

        cmd.SetAction(parseResult =>
        {
            var name = parseResult.GetValue(nameArg)!;
            var algo = parseResult.GetValue(algoOpt) ?? IssueSupport.DefaultAlgorithm(issuer: null);
            var force = parseResult.GetValue(forceOpt);

            var path = IssueSupport.OutputPath(parseResult.GetValue(dirArg)!, name, force);
            var pwd = PasswordInput.Resolve(parseResult.GetValue(passArg)!, "new certificate's password", isNew: true);

            IssueSupport.Issue(algo, path, force, signer => new Pq.CertificateSpec(
                Pq.CertificatePurpose.RootCa, name, pwd, signer,
                ServerIp: null, EmailAddress: null, Issuer: null));
        });

        return cmd;
    }
}
