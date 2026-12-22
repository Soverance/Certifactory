// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan.Tls;

using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using BcX509 = Org.BouncyCastle.X509.X509Certificate;

/// <summary>
/// Reports what one TLS endpoint negotiates, using BouncyCastle handshakes. BC 2.6.2 can
/// name the hybrid ML-KEM groups in a ClientHello but has no key-share logic for them, so
/// post-quantum support is detected rather than negotiated: a first ClientHello offers only
/// post-quantum groups with an empty key_share, which leaves a supporting server one valid
/// answer, a HelloRetryRequest naming the group it wants (RFC 8446 4.2.8). For a hybrid group
/// BC then aborts, as expected. Offering classical groups alongside would not do: a server may
/// take the classical key share it was already sent and never reveal that it supports more.
/// Unless the server picks ML-KEM-1024 on its own, it is asked again for that size: it is the
/// only one in NSA's CNSA 2.0 suite.
/// A classical handshake fetches the version, cipher suite and certificate chain, and a server
/// that refuses TLS 1.2 is tried with the versions before it, so that it is reported.
/// Never throws: every failure path returns
/// <see cref="TlsEndpointResult"/> with Succeeded=false and FailureReason set.
/// </summary>
public static class TlsProbe
{
    // IANA codepoints with the names KexClassifier knows, in order of preference: the hybrid
    // groups (RFC 10024) that clients use today, then ML-KEM on its own.
    private static readonly (int Id, string Name)[] PostQuantumGroups =
    {
        (0x11EC, "x25519mlkem768"),
        (0x11EB, "secp256r1mlkem768"),
        (0x11ED, "secp384r1mlkem1024"),
        (NamedGroup.MLKEM1024, "mlkem1024"),
        (NamedGroup.MLKEM768, "mlkem768"),
        (NamedGroup.MLKEM512, "mlkem512"),
    };

    private static readonly (int Id, string Name)[] MlKem1024Groups =
    {
        (NamedGroup.MLKEM1024, "mlkem1024"),
        (0x11ED, "secp384r1mlkem1024"),
    };

    // AES-256 with SHA-384, which both CNSA suites require. Offered first, so a server that
    // follows the client's order is reported with the best it can do.
    private static readonly int[] PreferredCipherSuites =
    {
        CipherSuite.TLS_AES_256_GCM_SHA384,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
    };

    // RSA key exchange without forward secrecy: in CNSA 1.0, but behind everything that has it.
    private static readonly int[] LastResortCipherSuites = { CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384 };

    private enum Offer { PostQuantum, MlKem1024, PureMlKem1024, Classical, Legacy }

    private static (int Id, string Name)[] GroupsFor(Offer offer) => offer switch
    {
        Offer.MlKem1024 => MlKem1024Groups,
        Offer.PureMlKem1024 => new[] { MlKem1024Groups[0] },
        _ => PostQuantumGroups
    };

    // ML-DSA-44/65/87 (IANA TLS SignatureScheme registry). BC cannot verify them in a
    // handshake, but offering them lets a server with an ML-DSA certificate send it.
    private static readonly int[] MlDsaSchemes = { 0x0904, 0x0905, 0x0906 };

    /// <summary>Probes <paramref name="host"/>:<paramref name="port"/>. With a connect
    /// override (--connect-to), every TCP connection goes to connectHost:connectPort
    /// instead, while SNI still names <paramref name="host"/>: the same handshake a
    /// client of <paramref name="host"/> would make, delivered to a different address.</summary>
    public static TlsEndpointResult Probe(
        string host, int port, TimeSpan timeout, string? connectHost = null, int? connectPort = null)
    {
        bool redirected = connectHost is not null || connectPort is not null;
        var dial = (Host: connectHost ?? host, Port: connectPort ?? port);
        var result = ProbeCore(host, port, dial, timeout);
        return redirected ? result with { ConnectTo = ConnectToRule.Format(dial.Host, dial.Port) } : result;
    }

    private static TlsEndpointResult ProbeCore(
        string host, int port, (string Host, int Port) dial, TimeSpan timeout)
    {
        try
        {
            var pq = Attempt(host, dial, timeout, Offer.PostQuantum);
            var pqGroup = SelectedGroup(pq.Client);
            string? mlKem1024 = pqGroup is null ? null : OtherMlKem1024(host, dial, timeout, pqGroup);

            // BC knows ML-KEM on its own, so that handshake gets as far as the certificate.
            if (pqGroup is not null && pq.Observed)
                return BuildSuccess(host, port, pq.Client, pq.Client, pqGroup, mlKem1024);

            // No post-quantum group (or no TLS 1.3 at all) is the normal answer of a classical
            // server, so any other outcome, a timeout included, goes on to the classical
            // handshake, which decides whether the endpoint is reachable.
            AttemptResult classical;
            try
            {
                classical = Attempt(host, dial, timeout, Offer.Classical);
            }
            catch (Exception ex) when (pqGroup is not null)
            {
                return WithoutChain(host, port, pq.Client, pqGroup, mlKem1024, ex.Message);
            }

            if (classical.Observed)
                return BuildSuccess(host, port, classical.Client, pq.Client, pqGroup, mlKem1024);

            var reason = classical.Error?.Message ?? "TLS handshake failed.";
            if (pqGroup is not null)
                return WithoutChain(host, port, pq.Client, pqGroup, mlKem1024, reason);

            // An alert, sent or received, means a TLS server that disagreed, maybe over the version.
            if (classical.Error is TlsFatalAlert or TlsFatalAlertReceived)
            {
                var legacy = Attempt(host, dial, timeout, Offer.Legacy);
                if (legacy.Observed) return BuildSuccess(host, port, legacy.Client, pq.Client, null, null);
            }
            return Failure(host, port, reason);
        }
        catch (Exception ex)
        {
            // DNS resolution failures, refused connections and connect timeouts surface
            // here: the endpoint can't be reached, so there is nothing to retry.
            return Failure(host, port, ex.Message);
        }
    }

    private static string? SelectedGroup(ProbeClient client) =>
        PostQuantumGroups.FirstOrDefault(g => g.Id == client.HelloRetryRequestGroupId).Name;

    // The best ML-KEM-1024 group the server accepts besides the one it chose, if any.
    private static string? OtherMlKem1024(string host, (string Host, int Port) dial, TimeSpan timeout, string chosen)
    {
        // Extra detail about an endpoint already known to support ML-KEM, so failing is no answer.
        string? Ask(Offer offer)
        {
            try { return SelectedGroup(Attempt(host, dial, timeout, offer).Client); }
            catch (Exception) { return null; }
        }

        const string pure = "mlkem1024", hybrid = "secp384r1mlkem1024";
        if (chosen == pure) return null;
        var best = chosen == hybrid ? hybrid : Ask(Offer.MlKem1024);
        // The server may prefer the hybrid, whatever the order it is offered in.
        if (best == hybrid) best = Ask(Offer.PureMlKem1024) ?? hybrid;
        return best == chosen ? null : best;
    }

    // sniHost names the server in the handshake; dial is where the TCP connection
    // goes. They differ only under --connect-to. Throws if the TCP connection fails;
    // handshake failures are returned.
    private static AttemptResult Attempt(
        string sniHost, (string Host, int Port) dial, TimeSpan timeout, Offer offer)
    {
        // One deadline for connect and handshake together. A read timeout would restart
        // with every byte received; closing the socket ends the attempt on time however
        // slowly the server talks.
        using var deadline = new CancellationTokenSource(timeout);
        using var tcp = new TcpClient();
        TimeoutException TimedOut(string what) => new(
            $"{what} {ConnectToRule.Format(dial.Host, dial.Port)} timed out after {timeout.TotalSeconds:0.##} s.");

        try
        {
            tcp.ConnectAsync(dial.Host, dial.Port, deadline.Token).AsTask().GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            throw TimedOut("Connection to");
        }

        var crypto = new ProbeCrypto();
        var client = new ProbeClient(crypto, sniHost, offer);
        // Before the server has answered, these are the key shares offered for TLS 1.3.
        crypto.GroupUsed = group =>
        {
            if (client.NegotiatedVersion is { } version && !TlsUtilities.IsTlsV13(version)) client.LegacyGroup = group;
        };
        using var closeOnDeadline = deadline.Token.Register(tcp.Close);
        try
        {
            var protocol = new ProbeProtocol(tcp.GetStream(), client);
            protocol.Connect(client);
            protocol.Close();
            return new AttemptResult(true, client, null);
        }
        catch (Exception ex)
        {
            // Connect() throws on any handshake failure (alerts, a closed socket, etc.):
            // the caller decides whether this is the expected post-quantum signal or a genuine
            // failure.
            return new AttemptResult(false, client,
                deadline.IsCancellationRequested ? TimedOut("TLS handshake with") : ex);
        }
    }

    private static TlsEndpointResult BuildSuccess(
        string host, int port, ProbeClient client, ProbeClient pqClient, string? pqGroup, string? mlKem1024)
    {
        // Stop at a certificate that can't be read, so the first in the list is always the
        // server's own. The endpoint is still worth reporting without it.
        var certParser = new Org.BouncyCastle.X509.X509CertificateParser();
        var chain = new List<BcX509>();
        string? unreadable = null;
        foreach (var der in client.CertDerChain)
        {
            try
            {
                chain.Add(certParser.ReadCertificate(der));
            }
            catch (Exception ex)
            {
                unreadable = $"certificate {chain.Count + 1} of the {client.CertDerChain.Count} it served is malformed: " +
                             ex.Message.Split('\n')[0].TrimEnd();
                break;
            }
        }

        return new TlsEndpointResult(
            host,
            port,
            true,
            // A server that chose a post-quantum group did so in TLS 1.3, with the suite it named there.
            pqGroup is not null ? "1.3" : TlsVersionString(client.NegotiatedVersion),
            CipherSuiteName(pqGroup is not null
                ? pqClient.HelloRetryRequestCipherSuite
                : client.NegotiatedCipherSuite),
            pqGroup ?? GroupName(client.NegotiatedGroupId) ?? client.LegacyGroup,
            chain,
            null,
            ChainUnavailableReason: unreadable,
            MlKem1024Group: mlKem1024);
    }

    /// <summary>The server's post-quantum key exchange is known from its HelloRetryRequest, but no
    /// classical handshake completed (e.g. it accepts post-quantum groups only), so the certificate
    /// chain is not. Still a successful probe: the key exchange is what matters most.</summary>
    private static TlsEndpointResult WithoutChain(
        string host, int port, ProbeClient client, string pqGroup, string? mlKem1024, string reason) =>
        new(host, port, true, "1.3", CipherSuiteName(client.HelloRetryRequestCipherSuite), pqGroup,
            Array.Empty<BcX509>(), null,
            ChainUnavailableReason: "supports post-quantum key exchange, but its certificate chain could not be " +
                                    $"fetched over a classical handshake: {reason}",
            MlKem1024Group: mlKem1024);

    private static string? CipherSuiteName(int? id) =>
        id is int cs ? CipherSuiteNames.Table.GetValueOrDefault(cs, "UNKNOWN") : null;

    private static TlsEndpointResult Failure(string host, int port, string reason) =>
        new(host, port, false, null, null, null, Array.Empty<BcX509>(), reason);

    // Task 3's protocol asset expects a bare version number ("1.3"/"1.2"), not BC's
    // human-readable "TLS 1.3".
    private static string? TlsVersionString(ProtocolVersion? version) =>
        version?.ToString().Replace("TLS ", "");

    // NamedGroup.GetName covers every group BC knows about and returns "UNKNOWN" for
    // anything else. Hybrid groups never reach here: BC can't complete a handshake with one.
    private static string? GroupName(int? id) =>
        id is null ? null : NamedGroup.GetName(id.Value);

    /// <summary>
    /// Reports the group each key exchange is set up with. Before TLS 1.3 there is no key_share
    /// extension: the server names its group in a message BC doesn't expose.
    /// </summary>
    private sealed class ProbeCrypto : BcTlsCrypto
    {
        public Action<string>? GroupUsed { get; set; }

        public ProbeCrypto() : base(new SecureRandom()) { }

        public override TlsECDomain CreateECDomain(TlsECConfig ecConfig)
        {
            GroupUsed?.Invoke(NamedGroup.GetName(ecConfig.NamedGroup));
            return base.CreateECDomain(ecConfig);
        }

        public override TlsDHDomain CreateDHDomain(TlsDHConfig dhConfig)
        {
            // Servers often use parameters of their own, which have a size but no name.
            GroupUsed?.Invoke(dhConfig.ExplicitGroup is { } group
                ? KexClassifier.DhPrefix + group.P.BitLength
                : NamedGroup.GetName(dhConfig.NamedGroup));
            return base.CreateDHDomain(dhConfig);
        }
    }

    private sealed record AttemptResult(bool Completed, ProbeClient Client, Exception? Error)
    {
        /// <summary>True when everything the CBOM needs was seen, even if the handshake then
        /// failed: BC can't verify an ML-DSA handshake signature, and a server may insist on a
        /// client certificate. Both come after the server has sent its certificate.</summary>
        public bool Observed => Completed || Client.CertDerChain.Count > 0;
    }

    /// <summary>
    /// DefaultTlsClient subclass that offers what <see cref="Offer"/> says: post-quantum
    /// groups alone, or BC's classical defaults for current or old versions. It pins SNI, and
    /// records what the server negotiated. The groups are recorded by <see cref="ProbeProtocol"/> — the
    /// generic <c>ProcessServerExtensions</c> hook never sees key_share (BC's
    /// protocol layer consumes/strips it before that callback fires).
    /// </summary>
    private sealed class ProbeClient : DefaultTlsClient
    {
        private readonly string _host;
        private readonly Offer _offer;

        private bool PostQuantumOnly => _offer is Offer.PostQuantum or Offer.MlKem1024 or Offer.PureMlKem1024;

        public ProtocolVersion? NegotiatedVersion { get; private set; }
        public int? NegotiatedCipherSuite { get; private set; }
        public int? NegotiatedGroupId { get; set; }
        public string? LegacyGroup { get; set; }   // in TLS 1.2 and before
        public int? HelloRetryRequestGroupId { get; set; }
        public int? HelloRetryRequestCipherSuite { get; set; }
        public List<byte[]> CertDerChain { get; } = new();

        public ProbeClient(TlsCrypto crypto, string host, Offer offer)
            : base(crypto)
        {
            _host = host;
            _offer = offer;
        }

        // RFC 6066 section 3: SNI carries a DNS name in its ASCII form, never an IP address.
        protected override IList<ServerName>? GetSniServerNames()
        {
            if (IPAddress.TryParse(_host, out _)) return null;
            var ascii = new IdnMapping().GetAscii(_host.TrimEnd('.'));
            return new List<ServerName> { new ServerName(NameType.host_name, Encoding.ASCII.GetBytes(ascii)) };
        }

        // BC's default of 32 KB is too small for a chain with SLH-DSA signatures (about 30 KB
        // each). The attempt's deadline already bounds what a server can make us read.
        public override int GetMaxHandshakeMessageSize() => 1 << 20;

        // Post-quantum groups exist only in TLS 1.3.
        public override ProtocolVersion[] GetProtocolVersions() => _offer switch
        {
            Offer.Classical => base.GetProtocolVersions(),
            Offer.Legacy => ProtocolVersion.TLSv11.DownTo(ProtocolVersion.TLSv10),
            _ => new[] { ProtocolVersion.TLSv13 }
        };

        protected override int[] GetSupportedCipherSuites()
        {
            var defaults = base.GetSupportedCipherSuites();
            if (_offer == Offer.Legacy) return defaults;
            return TlsUtilities.GetSupportedCipherSuites(Crypto, PreferredCipherSuites)
                .Union(defaults.Where(s => TlsUtilities.GetKeyExchangeAlgorithm(s) != KeyExchangeAlgorithm.RSA))
                .Union(TlsUtilities.GetSupportedCipherSuites(Crypto, LastResortCipherSuites))
                .Union(defaults)
                .ToArray();
        }

        // NB: despite the base signature's parameter name, this is NOT a list of
        // default named groups — it's NamedGroupRole values (ECDH/DH/KEM role
        // markers) inferred from the offered cipher suites.
        protected override IList<int> GetSupportedGroups(IList<int> namedGroupRoles) =>
            PostQuantumOnly
                ? GroupsFor(_offer).Select(g => g.Id).ToList()
                : base.GetSupportedGroups(namedGroupRoles);

        // Null sends an empty key_share: the request for a HelloRetryRequest.
        public override IList<int>? GetEarlyKeyShareGroups() =>
            PostQuantumOnly ? null : base.GetEarlyKeyShareGroups();

        // ML-DSA goes last, so a server that also has a classical certificate can keep using it.
        protected override IList<SignatureAndHashAlgorithm> GetSupportedSignatureAlgorithms() =>
            base.GetSupportedSignatureAlgorithms()
                .Concat(MlDsaSchemes.Select(SignatureScheme.GetSignatureAndHashAlgorithm))
                .ToList();

        public override void NotifyServerVersion(ProtocolVersion serverVersion)
        {
            base.NotifyServerVersion(serverVersion);
            NegotiatedVersion = serverVersion;
        }

        public override void NotifySelectedCipherSuite(int selectedCipherSuite)
        {
            base.NotifySelectedCipherSuite(selectedCipherSuite);
            NegotiatedCipherSuite = selectedCipherSuite;
        }

        public override TlsAuthentication GetAuthentication() => new Auth(this);

        private sealed class Auth : TlsAuthentication
        {
            private readonly ProbeClient _owner;
            public Auth(ProbeClient owner) => _owner = owner;

            public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
            {
                foreach (var c in serverCertificate.Certificate.GetCertificateList())
                {
                    _owner.CertDerChain.Add(c.GetEncoded());
                }
            }

            public TlsCredentials? GetClientCredentials(CertificateRequest certificateRequest) => null;
        }
    }

    /// <summary>
    /// Subclasses TlsClientProtocol (not just TlsClient) because the negotiated
    /// named group is not exposed anywhere else: SecurityParameters has no
    /// NamedGroup/SelectedGroup field, and by the time ProcessServerExtensions
    /// fires, BC has already consumed/stripped key_share to derive the handshake
    /// secret. ReceiveServerHelloMessage is the only point (for both a normal
    /// ServerHello and a HelloRetryRequest, which is wire-encoded as a ServerHello
    /// with IsHelloRetryRequest()==true) where the raw, unconsumed key_share
    /// extension is still present.
    /// </summary>
    private sealed class ProbeProtocol : TlsClientProtocol
    {
        private readonly ProbeClient _client;
        public ProbeProtocol(Stream stream, ProbeClient client) : base(stream) => _client = client;

        protected override ServerHello ReceiveServerHelloMessage(MemoryStream buf)
        {
            var sh = base.ReceiveServerHelloMessage(buf);
            if (sh.IsHelloRetryRequest()) _client.HelloRetryRequestCipherSuite = sh.CipherSuite;
            RecordServerHelloExtensions(sh.Extensions, sh.IsHelloRetryRequest());
            return sh;
        }

        private void RecordServerHelloExtensions(IDictionary<int, byte[]>? extensions, bool isHelloRetryRequest)
        {
            if (extensions == null || !extensions.ContainsKey(ExtensionType.key_share))
            {
                return;
            }

            if (isHelloRetryRequest)
            {
                _client.HelloRetryRequestGroupId = TlsExtensionsUtilities.GetKeyShareHelloRetryRequest(extensions);
            }
            else
            {
                var entry = TlsExtensionsUtilities.GetKeyShareServerHello(extensions);
                _client.NegotiatedGroupId = entry.NamedGroup;
            }
        }
    }
}
