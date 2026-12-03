// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan.Tls;

using System.Text;

/// <summary>
/// One <c>--connect-to HOST:PORT:CONNECT_HOST:CONNECT_PORT</c> rule, with curl's
/// meaning: a target matching HOST:PORT is reached over TCP at CONNECT_HOST:CONNECT_PORT,
/// while the TLS handshake (SNI) still names the original host. An empty HOST or PORT
/// matches any; an empty CONNECT_HOST or CONNECT_PORT keeps the target's own. IPv6
/// addresses go in brackets (<c>[::1]</c>). Typical use: scanning an origin server that
/// sits behind a CDN, through an ssh port-forward.
/// </summary>
public sealed record ConnectToRule(string? Host, int? Port, string? ConnectHost, int? ConnectPort)
{
    private const string Shape = "expected HOST:PORT:CONNECT_HOST:CONNECT_PORT, IPv6 addresses in brackets";

    public static ConnectToRule Parse(string spec)
    {
        var fields = Split(spec)
            ?? throw new ArgumentException($"Malformed --connect-to '{spec}' (unbalanced brackets; {Shape}).");
        if (fields.Count != 4)
            throw new ArgumentException($"Malformed --connect-to '{spec}' ({Shape}).");

        return new ConnectToRule(
            HostField(fields[0], spec), PortField(fields[1], spec),
            HostField(fields[2], spec), PortField(fields[3], spec));
    }

    /// <summary>The TCP endpoint for a target, from the first matching rule (as curl
    /// does). Null when no rule matches, or the match leaves the endpoint unchanged.</summary>
    public static (string Host, int Port)? Resolve(IEnumerable<ConnectToRule> rules, string host, int port)
    {
        var bare = Unbracket(host);
        var rule = rules.FirstOrDefault(r =>
            (r.Host is null || string.Equals(r.Host, bare, StringComparison.OrdinalIgnoreCase)) &&
            (r.Port is null || r.Port == port));
        if (rule is null) return null;

        var connectHost = rule.ConnectHost ?? bare;
        var connectPort = rule.ConnectPort ?? port;
        bool unchanged = string.Equals(connectHost, bare, StringComparison.OrdinalIgnoreCase) && connectPort == port;
        return unchanged ? null : (connectHost, connectPort);
    }

    /// <summary>host:port, with an IPv6 host bracketed.</summary>
    public static string Format(string host, int port)
    {
        var bare = Unbracket(host);
        return bare.Contains(':') ? $"[{bare}]:{port}" : $"{bare}:{port}";
    }

    private static string Unbracket(string host) =>
        host.Length >= 2 && host[0] == '[' && host[^1] == ']' ? host[1..^1] : host;

    // Splits on ':' outside brackets. Null when brackets don't balance.
    private static List<string>? Split(string s)
    {
        var parts = new List<string>();
        var sb = new StringBuilder();
        bool inBrackets = false;
        foreach (var ch in s)
        {
            if (ch == '[') { if (inBrackets) return null; inBrackets = true; }
            else if (ch == ']') { if (!inBrackets) return null; inBrackets = false; }

            if (ch == ':' && !inBrackets) { parts.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(ch);
        }
        if (inBrackets) return null;
        parts.Add(sb.ToString());
        return parts;
    }

    private static string? HostField(string field, string spec)
    {
        if (field.Length == 0) return null;
        if (field.Contains('[') || field.Contains(']'))
        {
            if (field.Length < 3 || field[0] != '[' || field[^1] != ']' || field[1..^1].Contains('[') || field[1..^1].Contains(']'))
                throw new ArgumentException($"Malformed --connect-to '{spec}' (bad bracketed host '{field}'; {Shape}).");
            return field[1..^1];
        }
        return field;
    }

    private static int? PortField(string field, string spec)
    {
        if (field.Length == 0) return null;
        if (!int.TryParse(field, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var port) || port < 1 || port > 65535)
            throw new ArgumentException($"Malformed --connect-to '{spec}' (port '{field}' is not 1-65535; {Shape}).");
        return port;
    }
}
