// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Certifactory.Tests.Scan.Remediate;

using Soverance.Certifactory.Scan.Remediate;
using Xunit;

public class AlgorithmPolicyTests
{
    [Theory]
    [InlineData("root-ca")]
    [InlineData("intermediate-ca")]
    [InlineData("leaf")]
    [InlineData("tls-endpoint")]
    public void Recommend_is_the_only_general_purpose_signature_in_CNSA_2(string role)
        => Assert.Equal(TargetAlgorithm.MlDsa87, AlgorithmPolicy.Recommend(role));

    [Theory]
    [InlineData("root-ca", TargetAlgorithm.MlDsa87)]          // a root has no issuer to match
    [InlineData("intermediate-ca", TargetAlgorithm.Hybrid)]
    [InlineData("leaf", TargetAlgorithm.Hybrid)]              // ML-DSA would get an RSA-only signature
    public void Recommend_UnderAHybridCa_MatchesTheIssuer(string role, TargetAlgorithm expected)
        => Assert.Equal(expected, AlgorithmPolicy.Recommend(role, underHybridCa: true));

    [Theory]
    [InlineData("root-ca", "ca")]
    [InlineData("intermediate-ca", "intermediate")]   // `ca` only makes self-signed roots
    [InlineData("leaf", "server")]
    [InlineData("tls-endpoint", "server")]
    public void CommandName_ByRole(string role, string expected)
        => Assert.Equal(expected, AlgorithmPolicy.CommandName(role));
}
