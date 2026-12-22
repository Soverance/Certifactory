// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;

public static class CodeSignCommand
{
    public static Command Build()
    {
        var nameArg = new Argument<string>("certificateName") { Description = "CN for the code-signing certificate." };
        var passArg = IssueSupport.PasswordArgument("certificatePassword", "Password to secure the PFX.");
        var caArg = new Argument<string>("rootCA") { Description = "Absolute path to the issuing CA PFX (a root, or an intermediate from `intermediate`)." };
        var caPassArg = IssueSupport.PasswordArgument("rootCAPassword", "Password for the issuing CA PFX.");
        var dirArg = new Argument<string>("exportDirectory") { Description = "Directory where the PFX will be written." };

        var algoOpt = IssueSupport.AlgorithmOption();
        var forceOpt = OutputFiles.ForceOption();
        var authenticodeOpt = new Option<bool>("--authenticode")
        {
            Description = "Add the Microsoft Individual Code Signing EKU (1.3.6.1.4.1.311.2.1.21) alongside the standard code-signing EKU. Lifetime Signing is deliberately NOT added: it would make Authenticode signatures expire with the certificate, defeating timestamping.",
        };
        var orgOpt = new Option<string?>("--org")
        {
            Description = "Publisher organization (O=). When omitted, the subject uses the default Soverance Studios org block.",
        };

        var cmd = new Command("codesign", "Generate a code-signing certificate signed by a root or intermediate CA.");
        cmd.Add(nameArg);
        cmd.Add(passArg);
        cmd.Add(caArg);
        cmd.Add(caPassArg);
        cmd.Add(dirArg);
        cmd.Add(algoOpt);
        cmd.Add(forceOpt);
        cmd.Add(authenticodeOpt);
        cmd.Add(orgOpt);

        cmd.SetAction(parseResult =>
        {
            var name = parseResult.GetValue(nameArg)!;
            var force = parseResult.GetValue(forceOpt);
            var authenticode = parseResult.GetValue(authenticodeOpt);
            var org = parseResult.GetValue(orgOpt);

            var path = IssueSupport.OutputPath(
                parseResult.GetValue(dirArg)!, name, force, issuerPath: parseResult.GetValue(caArg)!);
            var pwd = PasswordInput.Resolve(parseResult.GetValue(passArg)!, "new certificate's password", isNew: true);
            var caPwd = PasswordInput.Resolve(parseResult.GetValue(caPassArg)!, "issuing CA's password");
            var (issuer, algo) = IssueSupport.LoadIssuer(
                parseResult.GetValue(caArg)!, caPwd, Pq.CertificatePurpose.CodeSigning, parseResult.GetValue(algoOpt));

            IssueSupport.Issue(algo, path, force, signer => new Pq.CertificateSpec(
                Pq.CertificatePurpose.CodeSigning, name, pwd, signer,
                ServerIp: null,
                EmailAddress: null,
                Issuer: issuer,
                Organization: org,
                Authenticode: authenticode), $"Authenticode OIDs = {authenticode}");
        });

        return cmd;
    }
}
