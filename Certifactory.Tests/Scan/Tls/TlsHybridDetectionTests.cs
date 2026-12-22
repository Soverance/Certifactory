// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Soverance.Certifactory.Commands;
using Soverance.Certifactory.Scan;
using Soverance.Certifactory.Scan.Tls;
using Xunit;

namespace Certifactory.Tests.Scan.Tls;

/// <summary>
/// Hybrid key-exchange detection and deadlines, against scripted loopback servers: .NET's own
/// TLS server can't be made to prefer, or accept only, a hybrid group on every platform.
/// </summary>
[Collection(NetworkTests.Name)]
public sealed class TlsHybridDetectionTests
{
    [Theory]
    [InlineData(0x11EC, "x25519mlkem768")]
    [InlineData(0x11EB, "secp256r1mlkem768")]
    [InlineData(0x11ED, "secp384r1mlkem1024")]
    public void Hybrid_only_server_is_reported_with_its_key_exchange_and_a_warning(int group, string name)
    {
        using var server = new ScriptedServer((stream, hello) =>
        {
            // Answers a hybrid offer with a HelloRetryRequest; hangs up on anything else.
            if (hello.Groups.Contains(group)) stream.Write(HelloRetryRequest(hello.SessionId, group));
        });
        var opts = new TlsScanOptions(new[] { $"127.0.0.1:{server.Port}" }, null, null, false, 5, 1);

        var result = TlsScanRunner.Run(opts, "H", "2026-12-22T00:00:00Z", "1.0.0");

        result.ScannedCount.Should().Be(1);
        result.Warnings.Should().ContainSingle(w => w.Contains("certificate chain could not be fetched"));
        var proto = result.Document.Components.Single(c => c.CryptoProperties?.AssetType == "protocol");
        proto.CryptoProperties!.ProtocolProperties!.Version.Should().Be("1.3");
        proto.CryptoProperties.ProtocolProperties.CipherSuites!.Single().Name.Should().Be("TLS_AES_128_GCM_SHA256");
        result.Document.Dependencies.Single(d => d.Ref == proto.BomRef).DependsOn.Should().Equal("alg:kex:" + name);

        var summary = ScanSummary.Compute(result.Document);
        summary.TlsHybridKex.Should().Be(1);
        summary.CertificateCount.Should().Be(0);
    }

    [Fact]
    public void First_handshake_offers_only_post_quantum_groups_and_no_key_share()
    {
        using var server = new ScriptedServer((_, _) => { });
        TlsProbe.Probe("127.0.0.1", server.Port, TimeSpan.FromSeconds(5));

        var hellos = server.Hellos.ToArray();
        hellos.Should().HaveCount(3);   // the last offers versions before TLS 1.2, which have no use for the rest
        // A classical group or key share here would let a server skip the HelloRetryRequest
        // and hide that it supports a hybrid group.
        hellos[0].Groups.Should().Equal(0x11EC, 0x11EB, 0x11ED, 0x0202, 0x0201, 0x0200);
        hellos[0].KeyShareBytes.Should().Be(0);
        hellos[1].Groups.Should().NotIntersectWith(new[] { 0x11EC, 0x11EB, 0x11ED }).And.Contain(0x001D);
        hellos[1].SignatureSchemes.Should().Contain(new[] { 0x0904, 0x0905, 0x0906 });
    }

    [Fact]
    public void A_server_that_prefers_ml_kem_768_is_asked_about_1024()
    {
        TlsEndpointResult Probe(params int[] accepted)
        {
            using var server = new ScriptedServer((stream, hello) =>
            {
                int chosen = hello.Groups.FirstOrDefault(g => accepted.Contains(g));
                if (chosen != 0) stream.Write(HelloRetryRequest(hello.SessionId, chosen));
            });
            var result = TlsProbe.Probe("127.0.0.1", server.Port, TimeSpan.FromSeconds(5));
            server.Hellos.Last().Groups.Should().NotContain(0x11ED);   // the classical one is always last
            return result;
        }

        var both = Probe(0x11EC, 0x11ED);
        both.KexGroup.Should().Be("x25519mlkem768");
        both.MlKem1024Group.Should().Be("secp384r1mlkem1024");
        Probe(0x11EC).MlKem1024Group.Should().BeNull();
        Probe(0x11ED).MlKem1024Group.Should().BeNull();   // already the group reported
        Probe(0x11ED, 0x0202).MlKem1024Group.Should().Be("mlkem1024");
        Probe(0x11EC, 0x11ED, 0x0202).MlKem1024Group.Should().Be("mlkem1024");
    }

    [Theory]
    [InlineData(0x0202, "mlkem1024")]
    [InlineData(0x0201, "mlkem768")]
    public void Ml_kem_on_its_own_is_detected(int group, string name)
    {
        // Clients that don't offer it see such a server as classical.
        using var server = new ScriptedServer((stream, hello) =>
        {
            if (hello.Groups.Contains(group)) stream.Write(HelloRetryRequest(hello.SessionId, group));
        });
        TlsProbe.Probe("127.0.0.1", server.Port, TimeSpan.FromSeconds(5)).KexGroup.Should().Be(name);
    }

    [Fact]
    public void A_server_that_refuses_current_versions_is_tried_with_old_ones()
    {
        // Alert: fatal, protocol_version.
        using var server = new ScriptedServer((stream, _) => stream.Write(new byte[] { 0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46 }));
        TlsProbe.Probe("127.0.0.1", server.Port, TimeSpan.FromSeconds(5)).Succeeded.Should().BeFalse();
        server.Hellos.Should().HaveCount(3);
    }

    [Theory]
    [InlineData(false)]   // accepts, then says nothing
    [InlineData(true)]    // sends one byte at a time, which would keep a read timeout alive
    public async Task Timeout_ends_the_handshake_not_just_the_connect(bool drip)
    {
        using var stop = new CancellationTokenSource();
        using var server = new ScriptedServer((stream, _) =>
        {
            while (!stop.Token.WaitHandle.WaitOne(100))
                if (drip) stream.WriteByte(0x16);
        });

        var clock = Stopwatch.StartNew();
        // Its own thread, like the runner: other tests may be keeping the thread pool busy.
        var result = Task.Factory.StartNew(() => TlsProbe.Probe("127.0.0.1", server.Port, TimeSpan.FromSeconds(1)), TaskCreationOptions.LongRunning);
        try
        {
            (await Task.WhenAny(result, Task.Delay(TimeSpan.FromSeconds(20)))).Should().BeSameAs(result, "the probe must not hang");
            clock.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(10));
            (await result).Succeeded.Should().BeFalse();
        }
        finally { stop.Cancel(); }
    }

    [Fact]
    public void Many_silent_servers_still_time_out_on_time()
    {
        // More probes than the thread pool starts with: if they blocked it, the deadline
        // timers would fire many seconds late.
        int count = Math.Max(64, Environment.ProcessorCount * 4);
        using var stop = new ManualResetEventSlim();
        var servers = Enumerable.Range(0, count).Select(_ => new ScriptedServer((_, _) => stop.Wait())).ToList();
        try
        {
            var clock = Stopwatch.StartNew();
            var result = TlsScanRunner.Run(new TlsScanOptions(
                servers.Select(s => $"127.0.0.1:{s.Port}").ToArray(), null, null, false, 1, count), "H", "2026-12-22T00:00:00Z", "1.0.0");

            result.ScannedCount.Should().Be(0);
            result.Warnings.Should().HaveCount(count);
            clock.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(8));   // two attempts of 1 s each
        }
        finally
        {
            stop.Set();
            servers.ForEach(s => s.Dispose());
        }
    }

    [Fact]
    public void Failure_reasons_name_the_cause()
    {
        var refused = TlsProbe.Probe("127.0.0.1", 1, TimeSpan.FromSeconds(5));
        refused.FailureReason.Should().NotContain("One or more errors occurred");
    }

    [Fact]
    public void Exit_code_is_1_without_targets_or_when_none_could_be_scanned()
    {
        var cbom = Path.Combine(Directory.CreateTempSubdirectory().FullName, "cbom.json");
        int Run(params string[] args) => TlsScanCommand.Build().Parse(args).Invoke();

        Run("--output", cbom).Should().Be(1);
        File.Exists(cbom).Should().BeFalse();

        Run("127.0.0.1:1", "--output", cbom).Should().Be(1);
        File.Exists(cbom).Should().BeTrue();

        using var server = new ScriptedServer((stream, hello) =>
        {
            if (hello.Groups.Contains(0x11EC)) stream.Write(HelloRetryRequest(hello.SessionId, 0x11EC));
        });
        Run($"127.0.0.1:{server.Port}", "127.0.0.1:1", "--output", cbom).Should().Be(0);
    }

    [Theory]
    [InlineData("web.example", "web.example")]
    [InlineData("web.example.", "web.example")]
    [InlineData("münchen.example", "xn--mnchen-3ya.example")]
    [InlineData("127.0.0.1", null)]   // RFC 6066: never an IP address
    [InlineData("[::1]", null)]
    public void Server_name_is_sent_in_its_dns_form(string host, string? expected)
    {
        using var server = new ScriptedServer((_, _) => { });
        TlsProbe.Probe(host, 443, TimeSpan.FromSeconds(5), "127.0.0.1", server.Port);
        server.Hellos.Should().HaveCount(3).And.OnlyContain(h => h.ServerName == expected);
    }

    [Theory]
    [InlineData("--timeout", "0")]
    [InlineData("--concurrency", "-1")]
    public void Limits_below_one_are_rejected(string option, string value) =>
        TlsScanCommand.Build().Parse(new[] { "127.0.0.1:1", option, value }).Errors.Should().ContainSingle();

    /// <summary>A TLS 1.3 HelloRetryRequest selecting <paramref name="group"/> (RFC 8446 4.1.4).</summary>
    private static byte[] HelloRetryRequest(byte[] sessionId, int group)
    {
        var body = new List<byte> { 0x03, 0x03 };
        body.AddRange(SHA256.HashData(Encoding.ASCII.GetBytes("HelloRetryRequest")));
        body.Add((byte)sessionId.Length);
        body.AddRange(sessionId);
        body.AddRange(new byte[] { 0x13, 0x01, 0x00 });                      // TLS_AES_128_GCM_SHA256, no compression
        body.AddRange(new byte[] { 0x00, 0x0C });                            // extensions
        body.AddRange(new byte[] { 0x00, 0x2B, 0x00, 0x02, 0x03, 0x04 });    // supported_versions: 1.3
        body.AddRange(new byte[] { 0x00, 0x33, 0x00, 0x02, (byte)(group >> 8), (byte)group });   // key_share

        var message = new List<byte> { 0x02, 0x00, (byte)(body.Count >> 8), (byte)body.Count };
        message.AddRange(body);
        var record = new List<byte> { 0x16, 0x03, 0x03, (byte)(message.Count >> 8), (byte)message.Count };
        record.AddRange(message);
        return record.ToArray();
    }

    private sealed record ClientHello(byte[] SessionId, int[] Groups, int[] SignatureSchemes, int KeyShareBytes, string? ServerName);

    /// <summary>Accepts connections until disposed, parses each ClientHello, and hands it to a reply script.</summary>
    private sealed class ScriptedServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);

        public ConcurrentQueue<ClientHello> Hellos { get; } = new();
        public int Port { get; }

        public ScriptedServer(Action<Stream, ClientHello> reply)
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            // Own threads throughout: other tests may be keeping the thread pool busy.
            new Thread(() =>
            {
                while (true)
                {
                    TcpClient client;
                    try { client = _listener.AcceptTcpClient(); }
                    catch { return; }
                    new Thread(() => Serve(client, reply)) { IsBackground = true }.Start();
                }
            }) { IsBackground = true }.Start();
        }

        private void Serve(TcpClient client, Action<Stream, ClientHello> reply)
        {
            try
            {
                using (client)
                {
                    var stream = client.GetStream();
                    var header = new byte[5];
                    stream.ReadExactly(header);
                    var message = new byte[header[3] << 8 | header[4]];
                    stream.ReadExactly(message);
                    var hello = Parse(message);
                    Hellos.Enqueue(hello);
                    reply(stream, hello);
                    client.Client.Shutdown(SocketShutdown.Send);
                    stream.ReadByte();   // let the client read the reply and hang up first
                }
            }
            catch (IOException) { }      // the probe closes connections by design
            catch (SocketException) { }
        }

        private static ClientHello Parse(byte[] m)
        {
            int U16(int at) => m[at] << 8 | m[at + 1];
            int[] List(int at, int bytes) => Enumerable.Range(0, bytes / 2).Select(i => U16(at + 2 * i)).ToArray();

            int p = 4 + 2 + 32;                              // handshake header, version, random
            var sessionId = m[(p + 1)..(p + 1 + m[p])];
            p += 1 + m[p];
            p += 2 + U16(p);                                 // cipher suites
            p += 1 + m[p];                                   // compression methods
            int end = p + 2 + U16(p);
            p += 2;

            int[] groups = Array.Empty<int>(), schemes = Array.Empty<int>();
            int keyShareBytes = -1;
            string? serverName = null;
            while (p < end)
            {
                int type = U16(p), length = U16(p + 2), data = p + 4;
                if (type == 0x000A) groups = List(data + 2, U16(data));
                if (type == 0x000D) schemes = List(data + 2, U16(data));
                if (type == 0x0000) serverName = Encoding.ASCII.GetString(m, data + 5, U16(data + 3));
                if (type == 0x0033) keyShareBytes = U16(data);
                p = data + length;
            }
            return new ClientHello(sessionId, groups, schemes, keyShareBytes, serverName);
        }

        public void Dispose()
        {
            _listener.Stop();
        }
    }
}
