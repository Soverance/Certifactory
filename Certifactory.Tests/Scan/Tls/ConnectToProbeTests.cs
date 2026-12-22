// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Soverance.Certifactory.Pq;
using Soverance.Certifactory.Scan;
using Soverance.Certifactory.Scan.Tls;
using Xunit;

namespace Certifactory.Tests.Scan.Tls;

/// <summary>
/// --connect-to end to end: the probe dials a loopback server while the handshake
/// names another host. The server records the SNI it is offered, which proves the
/// split (TCP to the override, SNI from the target).
/// </summary>
[Collection(NetworkTests.Name)]
public sealed class ConnectToProbeTests : IDisposable
{
    private readonly X509Certificate2 _serverCert;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _serverTask;

    public ConcurrentQueue<string> SniSeen { get; } = new();
    private int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public ConnectToProbeTests()
    {
        var signer = SignerFactory.Create(KnownAlgorithms.Rsa4096);
        signer.GenerateKeyPair();
        var (_, pfx) = CertificateBuilder.BuildCertificateWithPfx(new CertificateSpec(
            CertificatePurpose.Server, "origin.example", "Pass", signer,
            ServerIp: "127.0.0.1", EmailAddress: null, Issuer: null));
        _serverCert = X509CertificateLoader.LoadPkcs12(pfx, "Pass",
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.MachineKeySet);

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();

        // Serve every connection (the probe may make two) until the test ends.
        _serverTask = Task.Run(async () =>
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_stop.Token); }
                catch { return; }

                _ = Task.Run(async () =>
                {
                    using (client)
                    using (var ssl = new SslStream(client.GetStream(), false))
                    {
                        try
                        {
                            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                            {
                                ServerCertificateSelectionCallback = (_, sni) =>
                                {
                                    SniSeen.Enqueue(sni ?? "");
                                    return _serverCert;
                                }
                            }, _stop.Token);
                        }
                        catch
                        {
                            // A probe attempt may abort mid-handshake by design.
                        }
                    }
                });
            }
        });
    }

    [Fact]
    public void Probe_dials_the_override_but_sends_the_target_as_sni()
    {
        var result = TlsProbe.Probe("origin.example", 443, TimeSpan.FromSeconds(10), "127.0.0.1", Port);

        result.Succeeded.Should().BeTrue(result.FailureReason);
        result.Host.Should().Be("origin.example");
        result.Port.Should().Be(443);
        result.ConnectTo.Should().Be($"127.0.0.1:{Port}");
        result.Chain[0].SubjectDN.ToString().Should().Contain("origin.example");
        SniSeen.Should().NotBeEmpty().And.OnlyContain(s => s == "origin.example");
    }

    [Fact]
    public void Runner_gives_a_redirected_endpoint_its_own_identity()
    {
        var opts = new TlsScanOptions(
            Targets: new[] { "origin.example:443" },
            TargetsFile: null, OutputPath: null, Summary: false, TimeoutSeconds: 10, Concurrency: 2,
            ConnectTo: new[] { $"origin.example:443:127.0.0.1:{Port}" });

        var result = TlsScanRunner.Run(opts, "H", "2026-12-03T00:00:00Z", "1.0.0");

        result.Warnings.Should().BeEmpty();
        var proto = result.Document.Components.Single(c => c.CryptoProperties?.AssetType == "protocol");
        proto.BomRef.Should().Be($"protocol:tls:origin.example:443@127.0.0.1:{Port}");
        proto.Name.Should().EndWith($"@ origin.example:443 via 127.0.0.1:{Port}");
        proto.Properties.Should().ContainSingle(p =>
            p.Name == TlsCbomBuilder.ConnectToPropertyName && p.Value == $"127.0.0.1:{Port}");
        result.Document.Dependencies.Should().Contain(d => d.Ref == proto.BomRef);
        SniSeen.Should().OnlyContain(s => s == "origin.example");

        Action summary = () => ScanSummary.Compute(result.Document);
        summary.Should().NotThrow();
    }

    [Fact]
    public void Unmatched_rules_warn_and_a_failed_redirect_names_the_dialed_address()
    {
        var opts = new TlsScanOptions(
            Targets: new[] { "127.0.0.1:1" },
            TargetsFile: null, OutputPath: null, Summary: false, TimeoutSeconds: 2, Concurrency: 2,
            ConnectTo: new[] { "nomatch.example:443:127.0.0.1:1" });

        var result = TlsScanRunner.Run(opts, "H", "2026-12-03T00:00:00Z", "1.0.0");
        result.Warnings.Should().Contain(w => w.Contains("No --connect-to rule matched"));

        var redirected = TlsScanRunner.Run(opts with { Targets = new[] { "dead.example:443" },
            ConnectTo = new[] { "dead.example:443:127.0.0.1:1" } }, "H", "2026-12-03T00:00:00Z", "1.0.0");
        redirected.Warnings.Should().Contain(w => w.StartsWith("dead.example:443 (via 127.0.0.1:1):"));
    }

    [Fact]
    public void A_malformed_rule_stops_the_run()
    {
        var opts = new TlsScanOptions(new[] { "origin.example:443" }, null, null, false, 2, 2,
            ConnectTo: new[] { "origin.example:443:127.0.0.1" });

        Action act = () => TlsScanRunner.Run(opts, "H", "2026-12-03T00:00:00Z", "1.0.0");
        act.Should().Throw<ArgumentException>().WithMessage("*origin.example:443:127.0.0.1*");
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        try { _serverTask.Wait(TimeSpan.FromSeconds(5)); } catch { }
        _serverCert.Dispose();
        _stop.Dispose();
    }
}
