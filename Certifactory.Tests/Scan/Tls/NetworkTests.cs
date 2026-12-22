// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using Xunit;

namespace Certifactory.Tests.Scan.Tls;

/// <summary>
/// Tests that hold real handshakes to real deadlines run on their own: beside the rest of the
/// suite, which generates RSA keys on every core, a server can miss a deadline of seconds.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class NetworkTests
{
    public const string Name = "network";
}
