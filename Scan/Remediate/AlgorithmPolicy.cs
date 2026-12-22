// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan.Remediate;

/// <summary>
/// Maps a controllable, quantum-vulnerable asset to a recommended PQC target: ml-dsa-87, or
/// hybrid for anything under a hybrid CA. NSA's CNSA 2.0 suite approves one general-purpose
/// signature algorithm, ML-DSA-87, "in any use case", so role, usage and lifetime don't matter.
/// Targets must be issuable and must end up safe: a hybrid certificate can only come from a
/// hybrid CA, and a hybrid CA signs a non-hybrid certificate with RSA alone, while ml-dsa-87
/// can be issued by any CA. Single source of truth — extend here when Certifactory adds algorithms.
/// </summary>
public static class AlgorithmPolicy
{
    // role: root-ca | intermediate-ca | leaf | tls-endpoint
    public static TargetAlgorithm Recommend(string role, bool underHybridCa = false) =>
        underHybridCa && role is not "root-ca" ? TargetAlgorithm.Hybrid : TargetAlgorithm.MlDsa87;

    /// <summary>
    /// Certifactory subcommand that reissues this role. Intermediates use
    /// `intermediate` (signed by an existing root) — `ca` would mint a new root.
    /// A leaf's purpose (server | email | code-signing) picks its command; a CBOM that
    /// doesn't record one gets `server`, the common case.
    /// </summary>
    public static string CommandName(string role, string? purpose = null) => (role, purpose) switch
    {
        ("root-ca", _) => "ca",
        ("intermediate-ca", _) => "intermediate",
        (_, "email") => "smime",
        (_, "code-signing") => "codesign",
        _ => "server",
    };
}
