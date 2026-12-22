// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;

public static class ServerCommand
{
    public static Command Build()
    {
        var nameArg = new Argument<string>("certificateName") { Description = "CN / DNS name for the server." };
        var passArg = IssueSupport.PasswordArgument("certificatePassword", "Password to secure the PFX.");
        var ipArg = new Argument<string>("serverIP") { Description = "Server IP address for SAN (may be empty)." };
        var caArg = new Argument<string>("rootCA") { Description = "Absolute path to the issuing CA PFX (a root, or an intermediate from `intermediate`)." };
        var caPassArg = IssueSupport.PasswordArgument("rootCAPassword", "Password for the issuing CA PFX.");
        var dirArg = new Argument<string>("exportDirectory") { Description = "Directory where the PFX will be written." };

        var algoOpt = IssueSupport.AlgorithmOption();
        var forceOpt = OutputFiles.ForceOption();

        var sanOpt = new Option<string[]>("--san")
        {
            Description = "Extra DNS name (wildcards allowed) or IP address for the SAN. Repeat for more than one.",
            Arity = ArgumentArity.ZeroOrMore,
            AllowMultipleArgumentsPerToken = false
        };

        var cmd = new Command("server", "Generate a server certificate signed by a root or intermediate CA.");
        cmd.Add(nameArg);
        cmd.Add(passArg);
        cmd.Add(ipArg);
        cmd.Add(caArg);
        cmd.Add(caPassArg);
        cmd.Add(dirArg);
        cmd.Add(algoOpt);
        cmd.Add(forceOpt);
        cmd.Add(sanOpt);

        cmd.SetAction(parseResult =>
        {
            var name = parseResult.GetValue(nameArg)!;
            var force = parseResult.GetValue(forceOpt);
            var ip = parseResult.GetValue(ipArg)!;
            var sans = parseResult.GetValue(sanOpt) ?? Array.Empty<string>();

            // Fail on a mistyped name before generating anything.
            Pq.SubjectNames.ServerSan(name, ip, sans);

            var path = IssueSupport.OutputPath(
                parseResult.GetValue(dirArg)!, name, force, issuerPath: parseResult.GetValue(caArg)!);
            var pwd = PasswordInput.Resolve(parseResult.GetValue(passArg)!, "new certificate's password", isNew: true);
            var caPwd = PasswordInput.Resolve(parseResult.GetValue(caPassArg)!, "issuing CA's password");
            var (issuer, algo) = IssueSupport.LoadIssuer(
                parseResult.GetValue(caArg)!, caPwd, Pq.CertificatePurpose.Server, parseResult.GetValue(algoOpt));

            IssueSupport.Issue(algo, path, force, signer => new Pq.CertificateSpec(
                Pq.CertificatePurpose.Server, name, pwd, signer,
                ServerIp: ip,
                EmailAddress: null,
                Issuer: issuer,
                SubjectAltNames: sans));
        });

        return cmd;
    }
}
