// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System.IO;
using System.Linq;
using FluentAssertions;
using Soverance.Certifactory.Commands;
using Soverance.Certifactory.Scan;
using Soverance.Certifactory.Scan.Remediate;
using Soverance.Certifactory.Scan.Risk;
using Xunit;

namespace Certifactory.Tests.Scan;

public class CbomParseTests
{
    [Theory]
    [InlineData("", "*empty*")]
    [InlineData("  \r\n", "*empty*")]
    [InlineData("junk", "*not valid JSON*")]
    [InlineData("{\"hello\":1}", "*not a CycloneDX CBOM*")]
    [InlineData("[]", "*not a CycloneDX CBOM*")]
    [InlineData("null", "*not a CycloneDX CBOM*")]
    [InlineData("{\"bomFormat\":\"SPDX\"}", "*not a CycloneDX CBOM*")]
    [InlineData("{\"bomFormat\":\"CycloneDX\",\"components\":5}", "*does not follow the CycloneDX format at $.components*")]
    public void Unusable_input_gets_a_plain_message(string json, string expected)
    {
        var act = () => CbomSerializer.Parse(json);
        act.Should().Throw<FormatException>().WithMessage(expected);
    }

    [Fact]
    public void Nulls_and_a_byte_order_mark_are_tolerated()
    {
        const string json = """
            {"bomFormat":"CycloneDX","components":[null,{"type":"x","bom-ref":null,"name":null,"properties":[null]}],
             "dependencies":[null,{"ref":null,"dependsOn":null}]}
            """;
        foreach (var text in new[] { json, (char)0xFEFF + json, "{\"bomFormat\":\"CycloneDX\",\"components\":null,\"dependencies\":null}" })
        {
            var doc = CbomSerializer.Parse(text);
            RiskScorer.Score(doc, new RiskOptions(), DateTime.UtcNow).Assets.Should().BeEmpty();
            RemediationPlanner.Plan(doc, new RiskOptions(), DateTime.UtcNow).TotalAssets.Should().Be(0);
        }
    }

    [Fact]
    public void The_older_tools_array_is_accepted()
    {
        var doc = CbomSerializer.Parse("""
            {"bomFormat":"CycloneDX","specVersion":"1.6",
             "metadata":{"timestamp":"2026-01-01T00:00:00Z","tools":[{"vendor":"x","name":"y","version":"1"}]},
             "components":[{"type":"x","bom-ref":"a","name":"b"}]}
            """);
        doc.Metadata!.Timestamp.Should().Be("2026-01-01T00:00:00Z");
        doc.Components.Should().ContainSingle();
    }

    [Theory]
    [InlineData("--format", "xml")]
    [InlineData("--top", "0")]
    [InlineData("--top", "-5")]
    public void Bad_option_values_are_refused(string option, string value)
    {
        RiskCommand.Build().Parse(new[] { option, value }).Errors.Should().NotBeEmpty();
        RemediateCommand.Build().Parse(new[] { option, value }).Errors.Should().NotBeEmpty();
    }

    [Fact]
    public void Missing_file_exits_one()
    {
        var args = new[] { "--input", Path.Combine(Path.GetTempPath(), "no-such-cbom.json") };
        RiskCommand.Build().Parse(args).Invoke().Should().Be(1);
        RemediateCommand.Build().Parse(args).Invoke().Should().Be(1);
    }
}
