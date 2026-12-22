// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan.Tls;

using System.Globalization;

/// <summary>Reads the TLS version of a CBOM protocol asset, which tools spell in different ways.</summary>
public static class TlsVersionText
{
    /// <summary>1.3 for "1.3", "TLS 1.3" or "TLSv1.3"; 0 for any SSL version; null if it can't be told.</summary>
    public static decimal? Parse(ProtocolProperties? protocol)
    {
        if (protocol?.Version is not { } version || !"tls".Equals(protocol.Type, StringComparison.OrdinalIgnoreCase))
            return null;
        if (version.StartsWith("SSL", StringComparison.OrdinalIgnoreCase)) return 0;

        var number = version.ToUpperInvariant().Replace("TLS", "").Trim(' ', 'V');
        return decimal.TryParse(number, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var parsed)
            ? parsed : null;
    }
}
