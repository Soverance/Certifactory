// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;

public static class SmimeCommand
{
    public static Command Build()
    {
        var nameArg = new Argument<string>("certificateName") { Description = "CN for the S/MIME certificate." };
        var passArg = IssueSupport.PasswordArgument("certificatePassword", "Password to secure the PFX.");
        var emailArg = new Argument<string>("userEmail") { Description = "Email address embedded in the certificate." };
        var caArg = new Argument<string>("rootCA") { Description = "Absolute path to the issuing CA PFX (a root, or an intermediate from `intermediate`)." };
        var caPassArg = IssueSupport.PasswordArgument("rootCAPassword", "Password for the issuing CA PFX.");
        var dirArg = new Argument<string>("exportDirectory") { Description = "Directory where the PFX will be written." };

        var algoOpt = IssueSupport.AlgorithmOption();
        var forceOpt = OutputFiles.ForceOption();

        var orgOpt = new Option<string?>("--org")
        {
            Description = "Organization (O=) to add to the subject. When omitted, the subject is the CN only.",
        };

        var cmd = new Command("smime", "Generate an S/MIME certificate signed by a root or intermediate CA.");
        cmd.Add(nameArg);
        cmd.Add(passArg);
        cmd.Add(emailArg);
        cmd.Add(caArg);
        cmd.Add(caPassArg);
        cmd.Add(dirArg);
        cmd.Add(algoOpt);
        cmd.Add(forceOpt);
        cmd.Add(orgOpt);

        cmd.SetAction(parseResult =>
        {
            var name = parseResult.GetValue(nameArg)!;
            var force = parseResult.GetValue(forceOpt);
            var email = parseResult.GetValue(emailArg)!;
            var org = parseResult.GetValue(orgOpt);

            Pq.SubjectNames.RequireEmail(email);

            var path = IssueSupport.OutputPath(
                parseResult.GetValue(dirArg)!, name, force, issuerPath: parseResult.GetValue(caArg)!);
            var pwd = PasswordInput.Resolve(parseResult.GetValue(passArg)!, "new certificate's password", isNew: true);
            var caPwd = PasswordInput.Resolve(parseResult.GetValue(caPassArg)!, "issuing CA's password");
            var (issuer, algo) = IssueSupport.LoadIssuer(
                parseResult.GetValue(caArg)!, caPwd, Pq.CertificatePurpose.Smime, parseResult.GetValue(algoOpt));

            IssueSupport.Issue(algo, path, force, signer => new Pq.CertificateSpec(
                Pq.CertificatePurpose.Smime, name, pwd, signer,
                ServerIp: null,
                EmailAddress: email,
                Issuer: issuer,
                Organization: org),
                IssueSupport.IsSignatureOnly(algo)
                    ? new[] { "Note: this certificate can sign mail but not receive encrypted mail." }
                    : Array.Empty<string>());
        });

        return cmd;
    }
}
