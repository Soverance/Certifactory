// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using FluentAssertions;
using Soverance.Certifactory.Scan;
using Xunit;

namespace Certifactory.Tests.Scan;

public class QuantumClassifierTests
{
    [Fact]
    public void Rsa_signature_oid_is_quantum_vulnerable()
    {
        var c = QuantumClassifier.Classify("1.2.840.113549.1.1.11"); // sha256WithRSAEncryption
        c.Name.Should().Be("RSA with SHA-256");
        c.Primitive.Should().Be("signature");
        c.Readiness.Should().Be(PqReadiness.Vulnerable);
        c.NistQuantumSecurityLevel.Should().Be(0);
    }

    [Fact]
    public void Rsa_key_oid_is_quantum_vulnerable_pke()
    {
        var c = QuantumClassifier.Classify("1.2.840.113549.1.1.1"); // rsaEncryption
        c.Primitive.Should().Be("pke");
        c.Readiness.Should().Be(PqReadiness.Vulnerable);
    }

    [Fact]
    public void MlDsa65_oid_is_quantum_safe_level_3()
    {
        var c = QuantumClassifier.Classify("2.16.840.1.101.3.4.3.18"); // id-ml-dsa-65
        c.Name.Should().Be("ML-DSA-65");
        c.Primitive.Should().Be("signature");
        c.Readiness.Should().Be(PqReadiness.QuantumSafe);
        c.NistQuantumSecurityLevel.Should().Be(3);
        c.ParameterSetIdentifier.Should().Be("65");
    }

    [Fact]
    public void SlhDsa256s_oid_is_quantum_safe_level_5()
    {
        var c = QuantumClassifier.Classify("2.16.840.1.101.3.4.3.24"); // id-slh-dsa-sha2-256s
        c.Name.Should().Be("SLH-DSA-SHA2-256s");
        c.Readiness.Should().Be(PqReadiness.QuantumSafe);
        c.NistQuantumSecurityLevel.Should().Be(5);
    }

    [Fact]
    public void MlDsa87_oid_is_quantum_safe_level_5()
    {
        var c = QuantumClassifier.Classify("2.16.840.1.101.3.4.3.19"); // id-ml-dsa-87
        c.Name.Should().Be("ML-DSA-87");
        c.Readiness.Should().Be(PqReadiness.QuantumSafe);
        c.NistQuantumSecurityLevel.Should().Be(5);
    }

    [Theory]
    [InlineData("1.2.840.113549.1.1.1",    AlgorithmFamily.IntegerFactorization)]   // rsaEncryption
    [InlineData("1.2.840.113549.1.1.11",   AlgorithmFamily.IntegerFactorization)]   // sha256WithRSA
    [InlineData("1.2.840.113549.1.1.13",   AlgorithmFamily.IntegerFactorization)]   // sha512WithRSA
    [InlineData("1.2.840.10045.2.1",       AlgorithmFamily.EllipticCurveDiscreteLog)] // id-ecPublicKey
    [InlineData("1.2.840.10045.4.3.2",     AlgorithmFamily.EllipticCurveDiscreteLog)] // ecdsa-with-SHA256
    [InlineData("2.16.840.1.101.3.4.3.17", AlgorithmFamily.ModuleLattice)]          // ML-DSA-44
    [InlineData("2.16.840.1.101.3.4.3.18", AlgorithmFamily.ModuleLattice)]          // ML-DSA-65
    [InlineData("2.16.840.1.101.3.4.3.19", AlgorithmFamily.ModuleLattice)]          // ML-DSA-87
    [InlineData("2.16.840.1.101.3.4.3.20", AlgorithmFamily.HashBased)]              // SLH-DSA-SHA2-128s
    [InlineData("2.16.840.1.101.3.4.3.24", AlgorithmFamily.HashBased)]              // SLH-DSA-SHA2-256s
    [InlineData("1.2.3.4.5",               AlgorithmFamily.Unknown)]
    public void Classifies_hardness_assumption_family(string oid, string expectedFamily)
        => QuantumClassifier.Classify(oid).Family.Should().Be(expectedFamily);

    // Legacy / less common algorithms that real OS certificate stores contain (e.g. SHA-1,
    // MD5 and MD2 RSA roots in every Windows Trusted Root store). All Shor-breakable.
    [Theory]
    [InlineData("1.2.840.113549.1.1.2",    "RSA with MD2",    AlgorithmFamily.IntegerFactorization)]
    [InlineData("1.2.840.113549.1.1.4",    "RSA with MD5",    AlgorithmFamily.IntegerFactorization)]
    [InlineData("1.2.840.113549.1.1.5",    "RSA with SHA-1",  AlgorithmFamily.IntegerFactorization)]
    [InlineData("1.2.840.113549.1.1.10",   "RSASSA-PSS",      AlgorithmFamily.IntegerFactorization)]
    [InlineData("1.2.840.113549.1.1.14",   "RSA with SHA-224",AlgorithmFamily.IntegerFactorization)]
    [InlineData("1.2.840.10045.4.1",       "ECDSA with SHA-1",AlgorithmFamily.EllipticCurveDiscreteLog)]
    [InlineData("1.2.840.10045.4.3.1",     "ECDSA with SHA-224", AlgorithmFamily.EllipticCurveDiscreteLog)]
    [InlineData("1.3.101.112",             "Ed25519",         AlgorithmFamily.EllipticCurveDiscreteLog)]
    [InlineData("1.3.101.113",             "Ed448",           AlgorithmFamily.EllipticCurveDiscreteLog)]
    [InlineData("1.2.840.10040.4.1",       "DSA",             AlgorithmFamily.FiniteFieldDiscreteLog)]
    [InlineData("1.2.840.10040.4.3",       "DSA with SHA-1",  AlgorithmFamily.FiniteFieldDiscreteLog)]
    [InlineData("2.16.840.1.101.3.4.3.2",  "DSA with SHA-256",AlgorithmFamily.FiniteFieldDiscreteLog)]
    public void Legacy_classical_algorithms_are_quantum_vulnerable_not_unknown(string oid, string name, string family)
    {
        var c = QuantumClassifier.Classify(oid);
        c.Name.Should().Be(name);
        c.Readiness.Should().Be(PqReadiness.Vulnerable);
        c.Family.Should().Be(family);
        c.Primitive.Should().NotBe("unknown");
    }

    [Fact]
    public void Family_values_are_the_documented_kebab_case_vocabulary()
    {
        AlgorithmFamily.IntegerFactorization.Should().Be("integer-factorization");
        AlgorithmFamily.EllipticCurveDiscreteLog.Should().Be("elliptic-curve-discrete-log");
        AlgorithmFamily.FiniteFieldDiscreteLog.Should().Be("finite-field-discrete-log");
        AlgorithmFamily.ModuleLattice.Should().Be("module-lattice");
        AlgorithmFamily.HashBased.Should().Be("hash-based");
        AlgorithmFamily.Unknown.Should().Be("unknown");
    }

    [Fact]
    public void Unknown_oid_is_not_applicable()
    {
        var c = QuantumClassifier.Classify("1.2.3.4.5");
        c.Readiness.Should().Be(PqReadiness.NotApplicable);
        c.Primitive.Should().Be("unknown");
        c.Name.Should().Contain("1.2.3.4.5");
    }

    [Fact]
    public void Null_or_empty_oid_returns_not_applicable_without_throwing()
    {
        var fromNull = QuantumClassifier.Classify(null!);
        fromNull.Readiness.Should().Be(PqReadiness.NotApplicable);
        fromNull.Primitive.Should().Be("unknown");

        var fromEmpty = QuantumClassifier.Classify("");
        fromEmpty.Readiness.Should().Be(PqReadiness.NotApplicable);
    }
}
