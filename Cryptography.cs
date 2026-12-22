// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory;

using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Soverance.Certifactory.Commands;

public class Cryptography
{
    public static bool testPfxPassword(string certificatePfx, string certificatePassword)
    {
        try
        {
            // Loaded via BouncyCastle without importing the key, so this works for every
            // key type (ML-DSA / SLH-DSA keys are refused by the Windows machine key store).
            X509Certificate2 cert = Pq.PfxExporter.LoadCertificate(certificatePfx, certificatePassword);
            Console.WriteLine("Password is correct.");
            Console.WriteLine("Subject = " + cert.Subject);
            Console.WriteLine("Thumbprint = " + cert.Thumbprint);
            Console.WriteLine("Issuer = " + cert.Issuer);
            Console.WriteLine("Not Before = " + cert.NotBefore);
            Console.WriteLine("Not After = " + cert.NotAfter);
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or InvalidOperationException)
        {
            // BouncyCastle reports a wrong password / corrupt file as IOException (MAC invalid).
            Console.WriteLine("Password is incorrect, or the PFX file is invalid.");
            return false;
        }
    }

    /// <summary>Paths `export` always writes. A hybrid PFX adds .alt.key.pem, known only once it is open.</summary>
    public static string[] ExportPaths(string certificatePfx, string exportPath) =>
        new[] { ".cer", ".crt.pem", ".key.pem", ".fullchain.pem" }
            .Select(suffix => Path.Combine(exportPath, Path.GetFileNameWithoutExtension(certificatePfx) + suffix)).ToArray();

    /// <summary>
    /// Exports a PFX as PEM files for Linux: the certificate (.cer and .crt.pem), the full
    /// chain (.fullchain.pem), the private key (.key.pem) and, for hybrid certificates, the
    /// post-quantum alt private key (.alt.key.pem). Works for every key type Certifactory
    /// generates. The PFX is read with BouncyCastle, not .NET's X509Certificate2, which
    /// cannot hand back ML-DSA / SLH-DSA private keys. Existing files are kept, and nothing
    /// is written, unless <paramref name="force"/> is set.
    /// </summary>
    public static void exportCertificatePem(string certificatePfx, string certificatePassword, string exportPath, bool force = false)
    {
        var chain = BuildFullChain(certificatePfx, certificatePassword);
        var (primary, alt) = Pq.PfxExporter.ExtractHybridKeyPairs(certificatePfx, certificatePassword);

        string certificateName = Path.GetFileNameWithoutExtension(certificatePfx);
        string certificatePem = Pem("CERTIFICATE", chain[0].GetEncoded());

        var files = new List<(string Path, string Pem, bool Secret)>();
        void Add(string suffix, string pem, bool secret = false) =>
            files.Add((Path.Combine(exportPath, certificateName + suffix), pem, secret));

        Add(".cer", certificatePem);
        Add(".crt.pem", certificatePem);
        Add(".key.pem", PrivateKeyPem(primary.Private), secret: true);

        // A hybrid PFX holds a second (post-quantum) private key under its "-alt" alias.
        if (alt is not null)
            Add(".alt.key.pem", PrivateKeyPem(alt.Private), secret: true);

        // <name>.fullchain.pem: the leaf followed by its issuing intermediate(s) — what
        // nginx / HAProxy / most Linux TLS servers expect. Roots are never included.
        string fullChainPem = string.Join("\n", chain.Select(c => Pem("CERTIFICATE", c.GetEncoded()))) + "\n";
        Add(".fullchain.pem", fullChainPem);

        Commands.OutputFiles.EnsureWritable(force, files.Select(f => f.Path).ToArray());
        Common.EnsureDirectoryExists(exportPath);
        foreach (var f in files)
            Commands.OutputFiles.Write(f.Path, Encoding.ASCII.GetBytes(f.Pem), force, f.Secret);
    }

    private static string Pem(string label, byte[] der) => new string(PemEncoding.Write(label, der));

    /// <summary>
    /// RSA keys keep the PKCS#1 "RSA PRIVATE KEY" form `export` has always written.
    /// Every other key type (ML-DSA, SLH-DSA, EC, ...) is written as PKCS#8 "PRIVATE KEY",
    /// the standard container OpenSSL 3.5+ reads for post-quantum keys. Unencrypted, as before.
    /// </summary>
    private static string PrivateKeyPem(AsymmetricKeyParameter privateKey)
    {
        var info = Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);
        return privateKey is RsaPrivateCrtKeyParameters
            ? Pem("RSA PRIVATE KEY", info.ParsePrivateKey().GetEncoded(Org.BouncyCastle.Asn1.Asn1Encodable.Der))
            : Pem("PRIVATE KEY", info.GetEncoded(Org.BouncyCastle.Asn1.Asn1Encodable.Der));
    }

    /// <summary>
    /// Orders the certificates inside a PFX into a chain: the key entry's certificate
    /// (the leaf), then each issuer found in the PFX, walking subject→issuer until a
    /// self-signed root (excluded) or a missing link. Read via BouncyCastle so the key
    /// algorithm doesn't matter.
    /// </summary>
    private static List<Org.BouncyCastle.X509.X509Certificate> BuildFullChain(string pfxPath, string password)
    {
        var store = Pq.Pkcs12Password.Load(File.ReadAllBytes(pfxPath), password);

        var all = new List<Org.BouncyCastle.X509.X509Certificate>();
        Org.BouncyCastle.X509.X509Certificate? leaf = null;
        foreach (string alias in store.Aliases)
        {
            if (Pq.PfxExporter.IsAltAlias(store, alias)) continue;   // a second key for the same certificate
            if (store.IsKeyEntry(alias))
            {
                leaf ??= store.GetCertificate(alias).Certificate;
                all.AddRange(store.GetCertificateChain(alias).Select(e => e.Certificate));
            }
            else if (store.GetCertificate(alias) is { } entry)
            {
                all.Add(entry.Certificate);
            }
        }
        if (leaf is null)
            throw new InvalidOperationException("PFX contains no private key entry.");

        static bool SelfSigned(Org.BouncyCastle.X509.X509Certificate c) => c.SubjectDN.Equivalent(c.IssuerDN);

        var chain = new List<Org.BouncyCastle.X509.X509Certificate> { leaf };
        var current = leaf;
        while (!SelfSigned(current))
        {
            var issuer = all.FirstOrDefault(c => c.SubjectDN.Equivalent(current.IssuerDN) && !c.Equals(current));
            if (issuer is null || SelfSigned(issuer) || chain.Contains(issuer)) break;
            chain.Add(issuer);
            current = issuer;
        }
        return chain;
    }

    /// <summary>Paths written by `ssh`: the private key, then the public key.</summary>
    public static string[] SshKeyPaths(string keyName, string exportPath)
    {
        string path = Path.Combine(exportPath, OutputFiles.SafeName(keyName));
        return new[] { path, path + ".pub" };
    }

    public static void generateSshKeyPair(string keyName, string comment, string exportPath, string type = "rsa", bool force = false)
    {
        var (privateKeyPem, publicKeyString) = type switch
        {
            "ed25519" => CreateEd25519SshKey(),
            "ecdsa-p384" => CreateEcdsaP384SshKey(),
            _ => CreateRsaSshKey()
        };

        // write files
        var paths = SshKeyPaths(keyName, exportPath);
        string privateKeyPath = paths[0];
        string publicKeyPath = paths[1];
        OutputFiles.EnsureWritable(force, paths);

        OutputFiles.Write(privateKeyPath, Encoding.ASCII.GetBytes(privateKeyPem), force);
        OutputFiles.Write(publicKeyPath, Encoding.UTF8.GetBytes($"{publicKeyString} {comment}\n"), force, secret: false);

        Console.WriteLine("SSH keypair generated successfully.");
        Console.WriteLine("Private key exported to " + privateKeyPath);
        Console.WriteLine("Public key exported to " + publicKeyPath);
        // Elsewhere the private key was already created owner-only.
        if (OperatingSystem.IsWindows())
            Console.WriteLine("NOTE: If you copy the private key to Linux or macOS, run there: chmod 600 " + Path.GetFileName(privateKeyPath));
    }

    private static (string PrivateKeyPem, string PublicKey) CreateRsaSshKey()
    {
        using RSA rsa = RSA.Create(4096);

        // private key: PKCS#1 PEM (universally accepted by OpenSSH)
        // public key: OpenSSH format, ssh-rsa <base64>
        byte[] sshPublicKeyBlob = BuildSshPublicKeyBlob(rsa.ExportParameters(false));
        return (rsa.ExportRSAPrivateKeyPem(), $"ssh-rsa {Convert.ToBase64String(sshPublicKeyBlob)}");
    }

    private static (string PrivateKeyPem, string PublicKey) CreateEd25519SshKey()
    {
        var generator = new Ed25519KeyPairGenerator();
        generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        AsymmetricCipherKeyPair keyPair = generator.GenerateKeyPair();

        // Ed25519 private keys only load in OpenSSH's own container, whose PEM must end in a newline.
        byte[] privateBlob = OpenSshPrivateKeyUtilities.EncodePrivateKey(keyPair.Private);
        byte[] publicBlob = OpenSshPublicKeyUtilities.EncodePublicKey(keyPair.Public);
        return (Pem("OPENSSH PRIVATE KEY", privateBlob) + "\n", $"ssh-ed25519 {Convert.ToBase64String(publicBlob)}");
    }

    private static (string PrivateKeyPem, string PublicKey) CreateEcdsaP384SshKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var point = key.ExportParameters(false).Q;

        // RFC 5656 section 3.1: the key type, the curve name, then the uncompressed point.
        using var blob = new MemoryStream();
        WriteSshString(blob, "ecdsa-sha2-nistp384");
        WriteSshString(blob, "nistp384");
        WriteSshBytes(blob, new byte[] { 4 }.Concat(point.X!).Concat(point.Y!).ToArray());
        return (key.ExportECPrivateKeyPem() + "\n", $"ecdsa-sha2-nistp384 {Convert.ToBase64String(blob.ToArray())}");
    }

    /// <summary>Paths written by `gpg`: the public key, then the secret key.</summary>
    public static string[] GpgKeyPaths(string keyName, string exportPath)
    {
        string path = Path.Combine(exportPath, OutputFiles.SafeName(keyName));
        return new[] { path + ".gpg.pub", path + ".gpg.sec" };
    }

    /// <summary>
    /// A key ID is 16 hex digits. gpg rejects one whose leading zeros were dropped.
    /// </summary>
    public static string FormatGpgKeyId(long keyId) => keyId.ToString("X16");

    /// <summary>
    /// Creates an RSA-4096 key ring: a sign + certify master key and an encryption subkey,
    /// self-signed and bound with SHA-384 (BouncyCastle's default is SHA-1).
    /// </summary>
    public static PgpKeyRingGenerator CreateGpgKeyRing(string userName, string email, string passphrase)
    {
        // generate two RSA 4096-bit key pairs (master + encryption subkey)
        var keyGenParams = new RsaKeyGenerationParameters(
            BigInteger.ValueOf(0x10001), new SecureRandom(), 4096, 12);

        var keyPairGen = new RsaKeyPairGenerator();
        keyPairGen.Init(keyGenParams);

        AsymmetricCipherKeyPair masterKeyPair = keyPairGen.GenerateKeyPair();
        AsymmetricCipherKeyPair encKeyPair = keyPairGen.GenerateKeyPair();

        // build master key with sign + certify capabilities
        PgpKeyPair pgpMasterKeyPair = new PgpKeyPair(
            PublicKeyAlgorithmTag.RsaGeneral, masterKeyPair, DateTime.UtcNow);

        PgpKeyPair pgpEncKeyPair = new PgpKeyPair(
            PublicKeyAlgorithmTag.RsaGeneral, encKeyPair, DateTime.UtcNow);

        // master key signature subpackets
        PgpSignatureSubpacketGenerator masterSubpacketGen = new PgpSignatureSubpacketGenerator();
        masterSubpacketGen.SetKeyFlags(false, PgpKeyFlags.CanSign | PgpKeyFlags.CanCertify);
        masterSubpacketGen.SetPreferredSymmetricAlgorithms(false, new int[]
        {
            (int)SymmetricKeyAlgorithmTag.Aes256,
            (int)SymmetricKeyAlgorithmTag.Aes192,
            (int)SymmetricKeyAlgorithmTag.Aes128
        });
        masterSubpacketGen.SetPreferredHashAlgorithms(false, new int[]
        {
            (int)HashAlgorithmTag.Sha384,
            (int)HashAlgorithmTag.Sha512,
            (int)HashAlgorithmTag.Sha256
        });

        // encryption subkey subpackets
        PgpSignatureSubpacketGenerator encSubpacketGen = new PgpSignatureSubpacketGenerator();
        encSubpacketGen.SetKeyFlags(false, PgpKeyFlags.CanEncryptCommunications | PgpKeyFlags.CanEncryptStorage);

        // build the key ring generator
        string identity = $"{userName} <{email}>";
        PgpKeyRingGenerator keyRingGen = new PgpKeyRingGenerator(
            PgpSignature.DefaultCertification,
            pgpMasterKeyPair,
            identity,
            SymmetricKeyAlgorithmTag.Aes256,
            HashAlgorithmTag.Sha384,
            true,   // UTF-8 passphrase, as gpg expects
            passphrase.ToCharArray(),
            true,
            masterSubpacketGen.Generate(),
            null,
            new SecureRandom());

        keyRingGen.AddSubKey(pgpEncKeyPair, encSubpacketGen.Generate(), null, HashAlgorithmTag.Sha384);
        return keyRingGen;
    }

    private static byte[] Armor(Action<Stream> encode)
    {
        var buffer = new MemoryStream();
        using (var armored = new ArmoredOutputStream(buffer, addVersionHeader: false))
            encode(armored);
        return buffer.ToArray();
    }

    public static void generateGpgKeyPair(string keyName, string userName, string email, string passphrase, string exportPath, bool force = false, bool configureGit = true)
    {
        Console.WriteLine("Generating GPG keypair...");
        PgpKeyRingGenerator keyRingGen = CreateGpgKeyRing(userName, email, passphrase);

        // export the public and secret key rings
        var paths = GpgKeyPaths(keyName, exportPath);
        string publicKeyPath = paths[0];
        string secretKeyPath = paths[1];
        OutputFiles.EnsureWritable(force, paths);
        OutputFiles.Write(publicKeyPath, Armor(s => keyRingGen.GeneratePublicKeyRing().Encode(s)), force, secret: false);
        OutputFiles.Write(secretKeyPath, Armor(s => keyRingGen.GenerateSecretKeyRing().Encode(s)), force);

        // extract and display the key ID
        PgpPublicKeyRing publicKeyRing = keyRingGen.GeneratePublicKeyRing();
        PgpPublicKey masterPublicKey = publicKeyRing.GetPublicKey();
        string keyId = FormatGpgKeyId(masterPublicKey.KeyId);

        Console.WriteLine("GPG keypair generated successfully.");
        Console.WriteLine("Key ID: " + keyId);
        Console.WriteLine("Public key exported to " + publicKeyPath);
        Console.WriteLine("Secret key exported to " + secretKeyPath);

        // attempt auto-import and full configuration via system gpg
        string gpgPath = FindGpgPath();

        if (gpgPath != null)
        {
            Console.WriteLine($"GPG found at: {gpgPath}");

            // 1. Configure gpg-agent BEFORE import so loopback pinentry is allowed
            ConfigureGpgAgent(gpgPath);

            // 2. Import the secret key using loopback pinentry to avoid GUI prompt
            Console.WriteLine("Attempting to import secret key...");
            bool importSuccess = false;
            try
            {
                var importProcess = new Process();
                importProcess.StartInfo.FileName = gpgPath;
                importProcess.StartInfo.Arguments = $"--batch --pinentry-mode loopback --passphrase-fd 0 --import \"{secretKeyPath}\"";
                importProcess.StartInfo.RedirectStandardInput = true;
                importProcess.StartInfo.RedirectStandardOutput = true;
                importProcess.StartInfo.RedirectStandardError = true;
                importProcess.StartInfo.UseShellExecute = false;
                importProcess.StartInfo.CreateNoWindow = true;
                importProcess.Start();
                importProcess.StandardInput.BaseStream.Write(Encoding.UTF8.GetBytes(passphrase));
                importProcess.StandardInput.Close();
                string importOutput = importProcess.StandardError.ReadToEnd();
                importProcess.WaitForExit();

                if (importProcess.ExitCode == 0)
                {
                    Console.WriteLine("Secret key imported successfully into GPG keyring.");
                    importSuccess = true;
                }
                else
                {
                    Console.WriteLine("GPG import failed: " + importOutput);
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("GPG import error: " + ex.Message);
            }

            if (importSuccess)
            {
                // 3. Set ownertrust to ultimate for our key
                SetKeyTrustUltimate(gpgPath, keyId);

                // 4. Pre-seed the passphrase into gpg-agent so user is never prompted
                PresetPassphrase(gpgPath, keyId, passphrase);

                // 5. Configure git for commit signing
                if (configureGit)
                {
                    ConfigureGitSigning(gpgPath, keyId);
                }
                else
                {
                    Console.WriteLine("Git was not changed. To sign commits with this key, run:");
                    PrintGitSigningCommands(gpgPath, keyId);
                }
            }
        }
        else
        {
            Console.WriteLine();
            Console.WriteLine("GPG was not found on this system.");
            Console.WriteLine("To import the key manually, install GPG and run:");
            Console.WriteLine($"  gpg --import \"{secretKeyPath}\"");
            Console.WriteLine();
            Console.WriteLine("Then configure git for commit signing:");
            Console.WriteLine($"  git config --global user.signingkey {keyId}");
            Console.WriteLine("  git config --global commit.gpgsign true");
        }

        Console.WriteLine();
        Console.WriteLine("To add the public key to GitHub, copy the contents of:");
        Console.WriteLine($"  {publicKeyPath}");
        Console.WriteLine("Then go to GitHub > Settings > SSH and GPG keys > New GPG key");
    }

    /// <summary>
    /// Finds the full path to gpg.exe by running "gpg --version".
    /// Returns the absolute path if found, null otherwise.
    /// </summary>
    private static string? FindGpgPath()
    {
        try
        {
            // first try running gpg directly to confirm it's available
            var process = new Process();
            process.StartInfo.FileName = "gpg";
            process.StartInfo.Arguments = "--version";
            process.StartInfo.RedirectStandardOutput = true;
            process.StartInfo.RedirectStandardError = true;
            process.StartInfo.UseShellExecute = false;
            process.StartInfo.CreateNoWindow = true;
            process.Start();
            process.WaitForExit();

            if (process.ExitCode != 0)
                return null;

            // resolve full path using where (Windows) or which (Unix)
            string whichCommand = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "where" : "which";
            var whereProcess = new Process();
            whereProcess.StartInfo.FileName = whichCommand;
            whereProcess.StartInfo.Arguments = "gpg";
            whereProcess.StartInfo.RedirectStandardOutput = true;
            whereProcess.StartInfo.RedirectStandardError = true;
            whereProcess.StartInfo.UseShellExecute = false;
            whereProcess.StartInfo.CreateNoWindow = true;
            whereProcess.Start();
            string output = whereProcess.StandardOutput.ReadToEnd();
            whereProcess.WaitForExit();

            if (whereProcess.ExitCode == 0)
            {
                // "where" on Windows may return multiple lines; take the first
                string firstLine = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                if (!string.IsNullOrWhiteSpace(firstLine))
                    return firstLine.Trim();
            }

            // fallback: gpg is in PATH but we couldn't resolve the full path
            return "gpg";
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Sets the ownertrust of the given key to ultimate so GPG
    /// does not display trust warnings when signing.
    /// </summary>
    private static void SetKeyTrustUltimate(string gpgPath, string keyId)
    {
        try
        {
            // --import-ownertrust requires the full 40-char fingerprint, not the short key ID
            string? fingerprint = GetFingerprint(gpgPath, keyId);
            if (fingerprint == null)
            {
                Console.WriteLine("Warning: could not determine fingerprint for key trust.");
                return;
            }

            // format: <fingerprint>:6:\n  (6 = ultimate trust)
            var process = new Process();
            process.StartInfo.FileName = gpgPath;
            process.StartInfo.Arguments = "--import-ownertrust";
            process.StartInfo.RedirectStandardInput = true;
            process.StartInfo.RedirectStandardOutput = true;
            process.StartInfo.RedirectStandardError = true;
            process.StartInfo.UseShellExecute = false;
            process.StartInfo.CreateNoWindow = true;
            process.Start();
            process.StandardInput.WriteLine($"{fingerprint}:6:");
            process.StandardInput.Close();
            string err = process.StandardError.ReadToEnd();
            process.WaitForExit();

            if (process.ExitCode == 0)
            {
                Console.WriteLine("Key trust set to ultimate.");
            }
            else
            {
                Console.WriteLine("Warning: could not set key trust: " + err);
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine("Warning: could not set key trust: " + ex.Message);
        }
    }

    /// <summary>
    /// Gets the full 40-character fingerprint for a key ID by parsing
    /// "gpg --list-keys --with-colons" output for the fpr field.
    /// </summary>
    private static string? GetFingerprint(string gpgPath, string keyId)
    {
        try
        {
            var process = new Process();
            process.StartInfo.FileName = gpgPath;
            process.StartInfo.Arguments = $"--list-keys --with-colons {keyId}";
            process.StartInfo.RedirectStandardOutput = true;
            process.StartInfo.RedirectStandardError = true;
            process.StartInfo.UseShellExecute = false;
            process.StartInfo.CreateNoWindow = true;
            process.Start();
            string output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();

            // colon-delimited output has fpr lines: fpr:::::::::<fingerprint>:
            foreach (string line in output.Split('\n'))
            {
                string trimmed = line.Trim();
                if (trimmed.StartsWith("fpr:"))
                {
                    string[] fields = trimmed.Split(':');
                    // fingerprint is in field index 9
                    if (fields.Length > 9 && !string.IsNullOrEmpty(fields[9]))
                        return fields[9];
                }
            }
        }
        catch { }

        return null;
    }

    /// <summary>
    /// Configures gpg-agent.conf with long-lived passphrase caching
    /// and allow-preset-passphrase so the passphrase can be pre-seeded.
    /// </summary>
    private static void ConfigureGpgAgent(string gpgPath)
    {
        try
        {
            // determine the GnuPG home directory
            string gnupgHome = GetGnupgHome(gpgPath);
            if (string.IsNullOrEmpty(gnupgHome))
            {
                Console.WriteLine("Warning: could not determine GnuPG home directory.");
                return;
            }

            // gpg creates its home folder on first use, which may not have happened yet. It
            // insists on a private one.
            if (OperatingSystem.IsWindows())
                Directory.CreateDirectory(gnupgHome);
            else
                Directory.CreateDirectory(gnupgHome,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            string agentConfPath = Path.Combine(gnupgHome, "gpg-agent.conf");
            string existingContent = File.Exists(agentConfPath) ? File.ReadAllText(agentConfPath) : "";

            // settings we want to ensure are present
            var requiredSettings = new Dictionary<string, string>
            {
                { "default-cache-ttl", "34560000" },
                { "max-cache-ttl", "34560000" },
                { "allow-preset-passphrase", "" },
                { "allow-loopback-pinentry", "" }
            };

            string updatedContent = existingContent;
            bool modified = false;

            foreach (var setting in requiredSettings)
            {
                string key = setting.Key;
                string value = setting.Value;
                string fullLine = string.IsNullOrEmpty(value) ? key : $"{key} {value}";

                // check if the setting already exists (as a non-comment line)
                bool found = false;
                foreach (string line in updatedContent.Split('\n'))
                {
                    string trimmed = line.Trim();
                    if (!trimmed.StartsWith("#") && trimmed.StartsWith(key))
                    {
                        found = true;
                        break;
                    }
                }

                if (!found)
                {
                    if (updatedContent.Length > 0 && !updatedContent.EndsWith("\n"))
                        updatedContent += "\n";
                    updatedContent += fullLine + "\n";
                    modified = true;
                }
            }

            if (modified)
            {
                File.WriteAllText(agentConfPath, updatedContent);
                Console.WriteLine("gpg-agent.conf updated with long-lived passphrase caching.");

                // reload the agent so the new config takes effect
                ReloadGpgAgent(gpgPath);
            }
            else
            {
                Console.WriteLine("gpg-agent.conf already configured for passphrase caching.");
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine("Warning: could not configure gpg-agent: " + ex.Message);
        }
    }

    /// <summary>
    /// Pre-seeds the passphrase into gpg-agent using gpg-preset-passphrase,
    /// so the user is never prompted for the passphrase during commit signing.
    /// </summary>
    private static void PresetPassphrase(string gpgPath, string keyId, string passphrase)
    {
        try
        {
            // get the keygrip for the signing key
            string? keygrip = GetKeygrip(gpgPath, keyId);
            if (keygrip == null)
            {
                Console.WriteLine("Warning: could not determine keygrip for passphrase preset.");
                return;
            }

            // find gpg-preset-passphrase in the same directory as gpg,
            // or in the libexec directory
            string? presetPath = FindPresetPassphraseTool(gpgPath);
            if (presetPath == null)
            {
                Console.WriteLine("Warning: gpg-preset-passphrase tool not found. You may be prompted for the passphrase on first use.");
                return;
            }

            var process = new Process();
            process.StartInfo.FileName = presetPath;
            process.StartInfo.Arguments = $"--preset {keygrip}";
            process.StartInfo.RedirectStandardInput = true;
            process.StartInfo.RedirectStandardOutput = true;
            process.StartInfo.RedirectStandardError = true;
            process.StartInfo.UseShellExecute = false;
            process.StartInfo.CreateNoWindow = true;
            process.Start();
            // The tool takes the passphrase as is on stdin; it does its own hex encoding for the agent.
            process.StandardInput.BaseStream.Write(Encoding.UTF8.GetBytes(passphrase));
            process.StandardInput.Close();
            process.WaitForExit();

            if (process.ExitCode == 0)
            {
                Console.WriteLine("Passphrase pre-seeded into gpg-agent. You will not be prompted for the passphrase.");
            }
            else
            {
                string err = process.StandardError.ReadToEnd();
                Console.WriteLine("Warning: could not preset passphrase: " + err);
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine("Warning: could not preset passphrase: " + ex.Message);
        }
    }

    /// <summary>
    /// Configures git globally for GPG commit signing, including
    /// setting gpg.program to the resolved gpg path.
    /// </summary>
    private static void ConfigureGitSigning(string gpgPath, string keyId)
    {
        try
        {
            RunGitConfig("user.signingkey", keyId);
            RunGitConfig("commit.gpgsign", "true");
            RunGitConfig("gpg.program", gpgPath);

            Console.WriteLine("Git configured for GPG commit signing:");
            Console.WriteLine($"  user.signingkey = {keyId}");
            Console.WriteLine($"  commit.gpgsign = true");
            Console.WriteLine($"  gpg.program = {gpgPath}");
        }
        catch (Exception ex)
        {
            Console.WriteLine("Warning: could not configure git: " + ex.Message);
            Console.WriteLine("You can configure git manually:");
            PrintGitSigningCommands(gpgPath, keyId);
        }
    }

    private static void PrintGitSigningCommands(string gpgPath, string keyId)
    {
        Console.WriteLine($"  git config --global user.signingkey {keyId}");
        Console.WriteLine("  git config --global commit.gpgsign true");
        Console.WriteLine($"  git config --global gpg.program \"{gpgPath}\"");
    }

    private static void RunGitConfig(string key, string value)
    {
        var process = new Process();
        process.StartInfo.FileName = "git";
        process.StartInfo.Arguments = $"config --global {key} \"{value}\"";
        process.StartInfo.RedirectStandardOutput = true;
        process.StartInfo.RedirectStandardError = true;
        process.StartInfo.UseShellExecute = false;
        process.StartInfo.CreateNoWindow = true;
        process.Start();
        process.WaitForExit();

        if (process.ExitCode != 0)
        {
            string err = process.StandardError.ReadToEnd();
            throw new Exception($"git config {key} failed: {err}");
        }
    }

    /// <summary>
    /// Returns the GnuPG home directory by parsing "gpg --version" output
    /// or falling back to the GNUPGHOME env var / default location.
    /// </summary>
    private static string GetGnupgHome(string gpgPath)
    {
        try
        {
            var process = new Process();
            process.StartInfo.FileName = gpgPath;
            process.StartInfo.Arguments = "--version";
            process.StartInfo.RedirectStandardOutput = true;
            process.StartInfo.RedirectStandardError = true;
            process.StartInfo.UseShellExecute = false;
            process.StartInfo.CreateNoWindow = true;
            process.Start();
            string output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();

            // look for "Home: <path>" in the output
            foreach (string line in output.Split('\n'))
            {
                string trimmed = line.Trim();
                if (trimmed.StartsWith("Home:"))
                {
                    string homePath = trimmed.Substring("Home:".Length).Trim();
                    return ConvertMsysPathIfNeeded(homePath);
                }
            }
        }
        catch { }

        // fallback to GNUPGHOME or default
        string? envHome = Environment.GetEnvironmentVariable("GNUPGHOME");
        if (!string.IsNullOrEmpty(envHome))
            return envHome;

        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "gnupg");

        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".gnupg");
    }

    /// <summary>
    /// Converts MSYS/Git-Bash-style Unix paths (e.g. /c/Users/scott/.gnupg)
    /// to Windows paths (e.g. C:\Users\scott\.gnupg) when running on Windows.
    /// </summary>
    private static string ConvertMsysPathIfNeeded(string path)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return path;

        // match MSYS-style paths: /<drive letter>/...
        if (path.Length >= 3 && path[0] == '/' && char.IsLetter(path[1]) && path[2] == '/')
        {
            return char.ToUpper(path[1]) + ":" + path.Substring(2).Replace('/', '\\');
        }

        return path;
    }

    /// <summary>
    /// Reloads gpg-agent so config changes take effect.
    /// </summary>
    private static void ReloadGpgAgent(string gpgPath)
    {
        try
        {
            // use gpg-connect-agent to reload
            string gpgDir = Path.GetDirectoryName(gpgPath) ?? "";
            string connectAgent = Path.Combine(gpgDir, "gpg-connect-agent");
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                connectAgent += ".exe";

            if (!File.Exists(connectAgent))
            {
                // try just the name on PATH
                connectAgent = "gpg-connect-agent";
            }

            var process = new Process();
            process.StartInfo.FileName = connectAgent;
            process.StartInfo.Arguments = "reloadagent /bye";
            process.StartInfo.RedirectStandardOutput = true;
            process.StartInfo.RedirectStandardError = true;
            process.StartInfo.UseShellExecute = false;
            process.StartInfo.CreateNoWindow = true;
            process.Start();
            process.WaitForExit();
        }
        catch { }
    }

    /// <summary>
    /// Gets the keygrip for a given key ID by parsing "gpg --list-keys --with-keygrip".
    /// </summary>
    private static string? GetKeygrip(string gpgPath, string keyId)
    {
        try
        {
            var process = new Process();
            process.StartInfo.FileName = gpgPath;
            process.StartInfo.Arguments = $"--list-keys --with-keygrip {keyId}";
            process.StartInfo.RedirectStandardOutput = true;
            process.StartInfo.RedirectStandardError = true;
            process.StartInfo.UseShellExecute = false;
            process.StartInfo.CreateNoWindow = true;
            process.Start();
            string output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();

            // the first "Keygrip = <hex>" line corresponds to the master signing key
            foreach (string line in output.Split('\n'))
            {
                string trimmed = line.Trim();
                if (trimmed.StartsWith("Keygrip = "))
                {
                    return trimmed.Substring("Keygrip = ".Length).Trim();
                }
            }
        }
        catch { }

        return null;
    }

    /// <summary>
    /// Locates the gpg-preset-passphrase tool, which may be in the same
    /// directory as gpg or in a libexec subdirectory.
    /// </summary>
    private static string? FindPresetPassphraseTool(string gpgPath)
    {
        string gpgDir = Path.GetDirectoryName(gpgPath) ?? "";
        string exeName = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
            ? "gpg-preset-passphrase.exe"
            : "gpg-preset-passphrase";

        // check same directory as gpg (Gpg4win puts everything in bin/)
        string sameDirPath = Path.Combine(gpgDir, exeName);
        if (File.Exists(sameDirPath))
            return sameDirPath;

        // check lib/gnupg/ — Git for Windows bundles it here
        // e.g. Git/usr/lib/gnupg/gpg-preset-passphrase.exe
        string libGnupgPath = Path.Combine(gpgDir, "..", "lib", "gnupg", exeName);
        if (File.Exists(libGnupgPath))
            return libGnupgPath;

        // check libexec/gnupg/
        string libexecGnupgPath = Path.Combine(gpgDir, "..", "libexec", "gnupg", exeName);
        if (File.Exists(libexecGnupgPath))
            return libexecGnupgPath;

        // check libexec/ directly
        string libexecPath = Path.Combine(gpgDir, "..", "libexec", exeName);
        if (File.Exists(libexecPath))
            return libexecPath;

        // check ../bin/ (alternative layout)
        string binPath = Path.Combine(gpgDir, "..", "bin", exeName);
        if (File.Exists(binPath))
            return binPath;

        // try on PATH as last resort
        try
        {
            string whichCommand = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "where" : "which";
            var process = new Process();
            process.StartInfo.FileName = whichCommand;
            process.StartInfo.Arguments = exeName.Replace(".exe", "");
            process.StartInfo.RedirectStandardOutput = true;
            process.StartInfo.RedirectStandardError = true;
            process.StartInfo.UseShellExecute = false;
            process.StartInfo.CreateNoWindow = true;
            process.Start();
            string output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();

            if (process.ExitCode == 0)
            {
                string firstLine = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                if (!string.IsNullOrWhiteSpace(firstLine))
                    return firstLine.Trim();
            }
        }
        catch { }

        return null;
    }

    private static byte[] BuildSshPublicKeyBlob(RSAParameters rsaParams)
    {
        // SSH public key blob format (RFC 4253):
        // string "ssh-rsa"
        // mpint  e (exponent)
        // mpint  n (modulus)
        using MemoryStream stream = new();
        WriteSshString(stream, "ssh-rsa");
        WriteSshBigInt(stream, rsaParams.Exponent!);
        WriteSshBigInt(stream, rsaParams.Modulus!);
        return stream.ToArray();
    }

    private static void WriteSshBytes(MemoryStream stream, byte[] data)
    {
        // write 4-byte big-endian length prefix followed by data
        byte[] length = BitConverter.GetBytes(data.Length);
        if (BitConverter.IsLittleEndian)
            Array.Reverse(length);
        stream.Write(length, 0, 4);
        stream.Write(data, 0, data.Length);
    }

    private static void WriteSshString(MemoryStream stream, string value)
    {
        WriteSshBytes(stream, Encoding.ASCII.GetBytes(value));
    }

    private static void WriteSshBigInt(MemoryStream stream, byte[] bigInt)
    {
        // SSH mpint format requires a leading zero byte if the MSB is set,
        // to distinguish positive integers from negative ones
        if (bigInt[0] >= 0x80)
        {
            byte[] padded = new byte[bigInt.Length + 1];
            padded[0] = 0;
            Array.Copy(bigInt, 0, padded, 1, bigInt.Length);
            WriteSshBytes(stream, padded);
        }
        else
        {
            WriteSshBytes(stream, bigInt);
        }
    }
}
