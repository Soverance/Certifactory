// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan.Tls;

using BcX509 = Org.BouncyCastle.X509.X509Certificate;

/// <summary>Result of one TLS endpoint probe. On failure, Succeeded is false and
/// FailureReason explains why; the other fields are null/empty. Host/Port are the
/// target as named (and sent as SNI); ConnectTo is the "host:port" actually dialed
/// when a --connect-to rule redirected it, else null. ChainUnavailableReason is set when the
/// probe succeeded but Chain is empty or incomplete (a server that accepts hybrid key exchange
/// only, or serves a malformed certificate).</summary>
public record TlsEndpointResult(
    string Host,
    int Port,
    bool Succeeded,
    string? TlsVersion,
    string? CipherSuite,
    string? KexGroup,
    IReadOnlyList<BcX509> Chain,
    string? FailureReason,
    string? ConnectTo = null,
    string? ChainUnavailableReason = null,
    // The best ML-KEM-1024 group the server accepts besides KexGroup, if any.
    string? MlKem1024Group = null);
