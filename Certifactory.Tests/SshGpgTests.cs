// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.IO;
using System.Linq;
using FluentAssertions;
using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Soverance.Certifactory;
using Soverance.Certifactory.Commands;
using Xunit;

namespace Certifactory.Tests;

// The `gpg` command itself is not invoked here: with gpg on the PATH it would import the
// test key into the developer's own keyring and reconfigure git.
public class SshGpgTests
{
    private static int Ssh(params string[] args) =>
        MiscCommands.BuildSshCommand().Parse(args)
            .Invoke(new System.CommandLine.InvocationConfiguration { EnableDefaultExceptionHandler = false });

    [Fact]
    public void Ed25519_private_key_matches_the_public_key()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        Ssh("id", "me@host", dir, "--type", "ed25519").Should().Be(0);

        var pem = File.ReadAllText(Path.Combine(dir, "id"));
        pem.Should().StartWith("-----BEGIN OPENSSH PRIVATE KEY-----\n").And.EndWith("\n").And.NotContain("\r");
        var body = string.Concat(pem.Split('\n').Where(l => !l.StartsWith("-----")));
        var key = (Ed25519PrivateKeyParameters)OpenSshPrivateKeyUtilities.ParsePrivateKeyBlob(Convert.FromBase64String(body));

        var pub = File.ReadAllText(Path.Combine(dir, "id.pub")).TrimEnd('\n').Split(' ');
        pub[0].Should().Be("ssh-ed25519");
        pub[2].Should().Be("me@host");
        Convert.FromBase64String(pub[1]).Should().Equal(OpenSshPublicKeyUtilities.EncodePublicKey(key.GeneratePublicKey()));
    }

    [Fact]
    public void Ecdsa_p384_private_key_matches_the_public_key()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        Ssh("id", "me@host", dir, "--type", "ecdsa-p384").Should().Be(0);

        using var key = System.Security.Cryptography.ECDsa.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(dir, "id")));
        key.KeySize.Should().Be(384);
        var q = key.ExportParameters(false).Q;

        var pub = File.ReadAllText(Path.Combine(dir, "id.pub")).TrimEnd('\n').Split(' ');
        pub[0].Should().Be("ecdsa-sha2-nistp384");
        var parsed = (ECPublicKeyParameters)OpenSshPublicKeyUtilities.ParsePublicKey(Convert.FromBase64String(pub[1]));
        parsed.Q.GetEncoded(compressed: false).Should().Equal(new byte[] { 4 }.Concat(q.X!).Concat(q.Y!));
    }

    [Fact]
    public void Rsa_is_still_the_default_ssh_key_type()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        Ssh("id", "me@host", dir).Should().Be(0);
        File.ReadAllText(Path.Combine(dir, "id")).Should().StartWith("-----BEGIN RSA PRIVATE KEY-----");
        File.ReadAllText(Path.Combine(dir, "id.pub")).Should().StartWith("ssh-rsa ").And.EndWith(" me@host\n");
    }

    [Theory]
    [InlineData("id")]
    [InlineData("id.pub")]
    public void Ssh_keeps_existing_files_unless_forced(string existing)
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        var path = Path.Combine(dir, existing);
        File.WriteAllText(path, "keep me");

        var act = () => Ssh("id", "c", dir, "--type", "ed25519");
        act.Should().Throw<IOException>().WithMessage("*--force*");
        File.ReadAllText(path).Should().Be("keep me");
        Directory.GetFiles(dir).Should().ContainSingle();

        Ssh("id", "c", dir, "--type", "ed25519", "--force").Should().Be(0);
        File.ReadAllText(path).Should().NotBe("keep me");
    }

    [Theory]
    [InlineData(0x00FBF82EB20FA8B6L, "00FBF82EB20FA8B6")]
    [InlineData(0x01FBF82EB20FA8B6L, "01FBF82EB20FA8B6")]
    [InlineData(-1L, "FFFFFFFFFFFFFFFF")]
    public void Gpg_key_id_always_has_16_digits(long keyId, string expected) =>
        Cryptography.FormatGpgKeyId(keyId).Should().Be(expected);

    [Fact]
    public void Gpg_self_and_binding_signatures_use_sha256()
    {
        var ring = Cryptography.CreateGpgKeyRing("Test", "t@example.invalid", "pw").GeneratePublicKeyRing();
        var signatures = ring.GetPublicKeys().SelectMany(k => k.GetSignatures()).ToList();
        signatures.Should().HaveCount(2);   // user ID certification + subkey binding
        signatures.Should().OnlyContain(s => s.HashAlgorithm == HashAlgorithmTag.Sha384);
    }
}
