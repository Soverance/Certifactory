// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.IO;
using System.Linq;
using FluentAssertions;
using Soverance.Certifactory.Commands;
using Xunit;

namespace Certifactory.Tests;

public class CommandInputTests
{
    [Fact]
    public void Password_sources_resolve()
    {
        var file = Path.GetTempFileName();
        File.WriteAllText(file, " spaced \r\n");
        Environment.SetEnvironmentVariable("CERTIFACTORY_TEST_PW", "from-env");

        PasswordInput.Resolve("literal", "PFX password").Should().Be("literal");
        PasswordInput.Resolve("file:" + file, "PFX password").Should().Be(" spaced ");
        PasswordInput.Resolve("env:CERTIFACTORY_TEST_PW", "PFX password").Should().Be("from-env");
        PasswordInput.Resolve("pass:env:x", "PFX password").Should().Be("env:x");
    }

    [Theory]
    [InlineData("")]
    [InlineData("pass:")]
    public void Empty_password_is_refused_only_for_new_files(string value)
    {
        PasswordInput.Resolve(value, "PFX password").Should().BeEmpty();
        var act = () => PasswordInput.Resolve(value, "PFX password", isNew: true);
        act.Should().Throw<ArgumentException>().WithMessage("*must not be empty*");
    }

    [Theory]
    [InlineData("file:Z:/no/such/file")]
    [InlineData("env:CERTIFACTORY_NO_SUCH_VARIABLE")]
    public void Missing_password_source_is_an_error(string value)
    {
        var act = () => PasswordInput.Resolve(value, "PFX password");
        act.Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData("web.example.com", "web.example.com")]
    [InlineData("*.example.com", "_wildcard.example.com")]
    [InlineData("A/B: Root", "A_B_ Root")]
    [InlineData("Acme, Inc. Root", "Acme, Inc. Root")]
    [InlineData("nul", "_nul")]            // Windows would open the device
    [InlineData("COM1.backup", "_COM1.backup")]
    [InlineData("console", "console")]
    public void Names_map_to_safe_file_names(string name, string expected) =>
        OutputFiles.SafeName(name).Should().Be(expected);

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("..")]
    public void Names_that_cannot_be_files_are_refused(string name)
    {
        var act = () => OutputFiles.SafeName(name);
        act.Should().Throw<ArgumentException>().WithMessage("*can't be used as a file name*");
    }

    [Fact]
    public void Paths_that_cannot_be_written_are_refused_up_front_even_when_forced()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        var folder = () => OutputFiles.EnsureWritable(force: true, dir);
        folder.Should().Throw<IOException>().WithMessage("*is a folder*");
        var tooLong = () => OutputFiles.EnsureWritable(force: true, Path.Combine(dir, new string('a', 300)));
        tooLong.Should().Throw<IOException>().WithMessage("*too long*");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]   // PowerShell can put a byte-order mark in front of what it pipes
    public void Piped_passwords_are_utf8(bool mark)
    {
        var utf8 = new System.Text.UTF8Encoding(mark);
        var bytes = utf8.GetPreamble().Concat(utf8.GetBytes("päss€ \r\nsecond\n")).ToArray();
        var reader = PasswordInput.Utf8Reader(new MemoryStream(bytes));
        reader.ReadLine().Should().Be("päss€ ");
        reader.ReadLine().Should().Be("second");
        reader.ReadLine().Should().BeNull();
    }

    [Fact]
    public void Existing_files_are_kept_unless_forced()
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory().FullName, "k.pfx");
        OutputFiles.Write(path, new byte[] { 1 }, force: false);

        var act = () => OutputFiles.Write(path, new byte[] { 2 }, force: false);
        act.Should().Throw<IOException>().WithMessage("*--force*");
        File.ReadAllBytes(path).Should().Equal(1);

        OutputFiles.Write(path, new byte[] { 2 }, force: true);
        File.ReadAllBytes(path).Should().Equal(2);
    }

    [Fact]
    public void Secret_files_are_owner_only_on_unix()
    {
        if (OperatingSystem.IsWindows()) return;   // Windows files inherit the folder's ACL
        const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        var dir = Directory.CreateTempSubdirectory().FullName;
        var key = Path.Combine(dir, "new.key");
        OutputFiles.Write(key, new byte[] { 1 }, force: false);
        File.GetUnixFileMode(key).Should().Be(ownerOnly);

        var loose = Path.Combine(dir, "loose.key");
        File.WriteAllText(loose, "old");
        File.SetUnixFileMode(loose, ownerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        OutputFiles.Write(loose, new byte[] { 2 }, force: true);
        File.GetUnixFileMode(loose).Should().Be(ownerOnly);
    }
}
