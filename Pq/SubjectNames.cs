// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Pq;

using System.Globalization;
using System.Net;
using System.Net.Mail;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;

/// <summary>
/// Validates and encodes the names a certificate carries: subject DNs, DNS names, IP
/// addresses and email addresses. Commands call the Parse/Require methods up front, so a
/// typo is reported before any key is generated.
/// </summary>
public static class SubjectNames
{
    // Letters, digits, hyphens and underscores; an optional leftmost wildcard label.
    // The last label can't be all digits, so a mistyped IP address isn't taken for a name.
    private static readonly Regex DnsName = new(
        @"\A(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*(?![0-9]+\z)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>Builds a DN from attribute values taken literally: commas, equals signs etc. are data.</summary>
    public static X509Name Build(params (DerObjectIdentifier Oid, string Value)[] attributes) => new(
        attributes.Select(a => a.Oid).ToList(),
        attributes.Select(a => Literal(a.Value)).ToList());

    // BouncyCastle reads a leading '#' as hex-encoded DER and drops a leading '\'.
    private static string Literal(string value) =>
        value.StartsWith('#') || value.StartsWith('\\') ? "\\" + value : value;

    /// <summary>Parses an IPv4 (four-part) or IPv6 address.</summary>
    public static IPAddress ParseIp(string value) =>
        TryParseIp(value) ?? throw new ArgumentException($"'{value}' is not a valid IP address.");

    /// <summary>
    /// The names a server certificate is valid for: its own name when that is a DNS name or an
    /// IP address, then the server's IP and any extras, each once. Throws if none is left, or
    /// if the IP or an extra is invalid.
    /// </summary>
    public static GeneralNames ServerSan(string certificateName, string? serverIp, IEnumerable<string>? extras)
    {
        var names = new List<GeneralName>();
        if (TryParseSan(certificateName) is { } own) names.Add(own);
        if (!string.IsNullOrEmpty(serverIp)) names.Add(Ip(ParseIp(serverIp)));
        names.AddRange((extras ?? Array.Empty<string>()).Select(ParseSan));
        if (names.Count == 0)
            throw new ArgumentException(
                $"'{certificateName}' is not a DNS name or IP address, so no client could match the certificate to a server. " +
                "Add the server's name with --san, or its IP address.");

        // DNS names compare case-insensitively; an IP's text form is its hex octets.
        return new GeneralNames(names.DistinctBy(n => (n.TagNo, n.Name.ToString()!.ToLowerInvariant())).ToArray());
    }

    /// <summary>Encodes a --san value: an IP address, or a DNS name (wildcards allowed).</summary>
    public static GeneralName ParseSan(string value) =>
        TryParseSan(value) ?? throw new ArgumentException($"'{value}' is not a valid DNS name or IP address.");

    private static GeneralName? TryParseSan(string value)
    {
        if (TryParseIp(value) is { } ip) return Ip(ip);
        var ascii = ToAscii(value);
        return ascii.Length <= 253 && DnsName.IsMatch(ascii) ? new GeneralName(GeneralName.DnsName, ascii) : null;
    }

    // Certificates and DNS carry an international name in its ASCII form ("müller.de" is
    // "xn--mller-kva.de"). A name that can't be converted is returned as is, and refused.
    private static string ToAscii(string value)
    {
        if (value.All(char.IsAscii)) return value;
        try { return new IdnMapping().GetAscii(value); }
        catch (ArgumentException) { return value; }
    }

    public static GeneralName Ip(IPAddress address) =>
        new(GeneralName.IPAddress, new DerOctetString(address.GetAddressBytes()));

    /// <summary>Throws unless the value is a bare email address (ASCII, as rfc822Name requires).</summary>
    public static void RequireEmail(string value)
    {
        if (!MailAddress.TryCreate(value, out var parsed) || parsed.Address != value || !value.All(char.IsAscii))
            throw new ArgumentException($"'{value}' is not a valid email address.");
    }

    // IPAddress.TryParse also takes shorthand such as "10.1", which is far more likely a typo here.
    private static IPAddress? TryParseIp(string value) =>
        IPAddress.TryParse(value, out var ip) && !value.Contains('%')
        && (ip.AddressFamily == AddressFamily.InterNetworkV6 || value.Count(c => c == '.') == 3)
            ? ip : null;
}
