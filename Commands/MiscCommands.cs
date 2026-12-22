// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Commands;

using System.CommandLine;

public static class MiscCommands
{
    public static Command BuildVersionCommand()
    {
        var cmd = new Command("version", "Print Certifactory version.");
        cmd.SetAction(_ =>
        {
            Console.WriteLine("Certifactory Version " + Common.GetAssemblyVersion());
        });
        return cmd;
    }

    public static Command BuildTestPfxCommand()
    {
        var pfxArg = new Argument<string>("pfx") { Description = "Absolute path to a PFX certificate bundle." };
        var passwordArg = IssueSupport.PasswordArgument("password", "Password to test against the PFX.");

        var cmd = new Command("testpfx", "Test a PFX password and display certificate details.");
        cmd.Add(pfxArg);
        cmd.Add(passwordArg);
        cmd.SetAction(parseResult =>
        {
            var pfx = parseResult.GetValue(pfxArg)!;
            var pwd = PasswordInput.Resolve(parseResult.GetValue(passwordArg)!, "PFX password");
            // Exit 1 on failure so scripts can branch on the result.
            return Cryptography.testPfxPassword(pfx, pwd) ? 0 : 1;
        });
        return cmd;
    }

    public static Command BuildExportCommand()
    {
        var pfxArg = new Argument<string>("pfx") { Description = "Absolute path to a PFX certificate bundle." };
        var passwordArg = IssueSupport.PasswordArgument("password", "Password used to secure the PFX bundle.");
        var dirArg = new Argument<string>("exportDirectory") { Description = "Directory where PEM files will be written." };
        var forceOpt = OutputFiles.ForceOption();

        var cmd = new Command("export", "Export PFX as PEM-encoded files for Linux.");
        cmd.Add(pfxArg);
        cmd.Add(passwordArg);
        cmd.Add(dirArg);
        cmd.Add(forceOpt);
        cmd.SetAction(parseResult =>
        {
            var pfx = parseResult.GetValue(pfxArg)!;
            var dir = parseResult.GetValue(dirArg)!;
            var force = parseResult.GetValue(forceOpt);
            OutputFiles.EnsureWritable(force, Cryptography.ExportPaths(pfx, dir));
            var pwd = PasswordInput.Resolve(parseResult.GetValue(passwordArg)!, "PFX password");
            Cryptography.exportCertificatePem(pfx, pwd, dir, force);
            Console.WriteLine("PEM formatted certificates exported to " + dir);
        });
        return cmd;
    }

    public static Command BuildSshCommand()
    {
        var keyArg = new Argument<string>("keyName") { Description = "Name for the output key files." };
        var commentArg = new Argument<string>("comment") { Description = "Comment embedded in the public key." };
        var dirArg = new Argument<string>("exportDirectory") { Description = "Directory where keys will be written." };

        var typeOpt = new Option<string>("--type")
        {
            Description = "Key type: rsa (4096-bit, default), ecdsa-p384, or ed25519 (not in NSA's CNSA suites).",
            DefaultValueFactory = _ => "rsa"
        };
        typeOpt.AcceptOnlyFromAmong("rsa", "ecdsa-p384", "ed25519");
        var forceOpt = OutputFiles.ForceOption();

        var cmd = new Command("ssh", "Generate an SSH keypair (4096-bit RSA, ECDSA P-384 or Ed25519).");
        cmd.Add(keyArg);
        cmd.Add(commentArg);
        cmd.Add(dirArg);
        cmd.Add(typeOpt);
        cmd.Add(forceOpt);
        cmd.SetAction(parseResult =>
        {
            var keyName = parseResult.GetValue(keyArg)!;
            var comment = parseResult.GetValue(commentArg)!;
            var dir = parseResult.GetValue(dirArg)!;
            var force = parseResult.GetValue(forceOpt);
            OutputFiles.EnsureWritable(force, Cryptography.SshKeyPaths(keyName, dir));
            Common.EnsureDirectoryExists(dir);
            Cryptography.generateSshKeyPair(keyName, comment, dir, parseResult.GetValue(typeOpt)!, force);
        });
        return cmd;
    }

    public static Command BuildGpgCommand()
    {
        var keyArg = new Argument<string>("keyName") { Description = "Name for the output key files." };
        var userArg = new Argument<string>("userName") { Description = "Real name for the GPG User ID." };
        var emailArg = new Argument<string>("email") { Description = "Email for the GPG User ID." };
        var passArg = new Argument<string>("passphrase") { Description = "Passphrase to protect the private key. " + PasswordInput.Help };
        var dirArg = new Argument<string>("exportDirectory") { Description = "Directory where keys will be written." };

        var noGitOpt = new Option<bool>("--no-git-config")
        {
            Description = "Leave the global git configuration alone and print the commands that enable commit signing instead."
        };
        var forceOpt = OutputFiles.ForceOption();

        var cmd = new Command("gpg", "Generate a 4096-bit RSA GPG keypair for commit signing.");
        cmd.Add(keyArg);
        cmd.Add(userArg);
        cmd.Add(emailArg);
        cmd.Add(passArg);
        cmd.Add(dirArg);
        cmd.Add(noGitOpt);
        cmd.Add(forceOpt);
        cmd.SetAction(parseResult =>
        {
            var keyName = parseResult.GetValue(keyArg)!;
            var user = parseResult.GetValue(userArg)!;
            var email = parseResult.GetValue(emailArg)!;
            var dir = parseResult.GetValue(dirArg)!;
            var force = parseResult.GetValue(forceOpt);
            OutputFiles.EnsureWritable(force, Cryptography.GpgKeyPaths(keyName, dir));
            var passphrase = PasswordInput.Resolve(parseResult.GetValue(passArg)!, "GPG passphrase", isNew: true);
            Common.EnsureDirectoryExists(dir);
            Cryptography.generateGpgKeyPair(
                keyName, user, email, passphrase, dir, force, configureGit: !parseResult.GetValue(noGitOpt));
        });
        return cmd;
    }
}
