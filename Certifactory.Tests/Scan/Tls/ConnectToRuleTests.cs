// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

using System;
using FluentAssertions;
using Soverance.Certifactory.Scan.Tls;
using Xunit;

namespace Certifactory.Tests.Scan.Tls;

public class ConnectToRuleTests
{
    [Fact]
    public void Parses_all_four_fields()
    {
        ConnectToRule.Parse("soverance.com:443:127.0.0.1:8443")
            .Should().Be(new ConnectToRule("soverance.com", 443, "127.0.0.1", 8443));
    }

    [Fact]
    public void Empty_fields_are_wildcards_or_keep_the_original()
    {
        ConnectToRule.Parse(":443:127.0.0.1:")
            .Should().Be(new ConnectToRule(null, 443, "127.0.0.1", null));
        ConnectToRule.Parse(":::")
            .Should().Be(new ConnectToRule(null, null, null, null));
    }

    [Fact]
    public void Bracketed_ipv6_hosts_are_unbracketed()
    {
        ConnectToRule.Parse("[2001:db8::1]:443:[::1]:8443")
            .Should().Be(new ConnectToRule("2001:db8::1", 443, "::1", 8443));
    }

    [Theory]
    [InlineData("soverance.com:443:127.0.0.1")]          // three fields
    [InlineData("soverance.com:443:127.0.0.1:8443:9")]   // five fields
    [InlineData("soverance.com:443:127.0.0.1:0")]        // port out of range
    [InlineData("soverance.com:443:127.0.0.1:65536")]
    [InlineData("soverance.com:https:127.0.0.1:8443")]   // non-numeric port
    [InlineData("soverance.com:+443:127.0.0.1:8443")]    // sign not allowed
    [InlineData("[::1:443:127.0.0.1:8443")]              // unbalanced bracket
    [InlineData("a[b]:443:127.0.0.1:8443")]              // bracket inside a name
    [InlineData("[]:443:127.0.0.1:8443")]                // empty brackets
    public void Malformed_specs_throw_with_the_spec_in_the_message(string spec)
    {
        Action act = () => ConnectToRule.Parse(spec);
        act.Should().Throw<ArgumentException>().WithMessage($"*{spec}*");
    }

    [Fact]
    public void Resolve_uses_the_first_matching_rule_like_curl()
    {
        var rules = new[]
        {
            ConnectToRule.Parse("soverance.com:443:127.0.0.1:8443"),
            ConnectToRule.Parse(":443:10.0.0.9:"),
        };

        ConnectToRule.Resolve(rules, "soverance.com", 443).Should().Be(("127.0.0.1", 8443));
        ConnectToRule.Resolve(rules, "vanalytics.soverance.com", 443).Should().Be(("10.0.0.9", 443));
        ConnectToRule.Resolve(rules, "soverance.com", 8443).Should().BeNull();   // port doesn't match
    }

    [Fact]
    public void Resolve_matches_hosts_case_insensitively()
    {
        var rules = new[] { ConnectToRule.Parse("Soverance.COM:443:127.0.0.1:8443") };
        ConnectToRule.Resolve(rules, "soverance.com", 443).Should().Be(("127.0.0.1", 8443));
    }

    [Fact]
    public void Resolve_returns_null_when_the_rule_changes_nothing()
    {
        var rules = new[] { ConnectToRule.Parse("soverance.com:443::") };
        ConnectToRule.Resolve(rules, "soverance.com", 443).Should().BeNull();
    }

    [Fact]
    public void Resolve_keeps_the_target_port_when_connect_port_is_empty()
    {
        var rules = new[] { ConnectToRule.Parse("soverance.com::203.0.113.7:") };
        ConnectToRule.Resolve(rules, "soverance.com", 8443).Should().Be(("203.0.113.7", 8443));
    }

    [Fact]
    public void Resolve_matches_a_bracketed_ipv6_target()
    {
        var rules = new[] { ConnectToRule.Parse("[2001:db8::1]:443:127.0.0.1:8443") };
        ConnectToRule.Resolve(rules, "[2001:db8::1]", 443).Should().Be(("127.0.0.1", 8443));
    }

    [Theory]
    [InlineData("127.0.0.1", 8443, "127.0.0.1:8443")]
    [InlineData("::1", 8443, "[::1]:8443")]
    [InlineData("[::1]", 8443, "[::1]:8443")]
    public void Format_brackets_ipv6(string host, int port, string expected)
    {
        ConnectToRule.Format(host, port).Should().Be(expected);
    }
}
