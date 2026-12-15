using System;
using System.Collections.Generic;
using System.Linq;

using NUnit.Framework;

namespace acryptohashnet.UnitTests;

[TestFixture]
public class Blake2sTests
{
    [TestCaseSource(nameof(BasicTestCases))]
    public void Validate_BasicTestCase(string input, string hexExpected)
    {
        var actual = new Blake2s().ComputeHash(input.GetUtf8Bytes()).ToHexString();
        Assert.That(actual, Is.EqualTo(hexExpected));
    }

    [TestCaseSource(nameof(OfficialTestCases))]
    public void Validate_OfficialTestCase(string hexInput, string hexExpected)
    {
        var actual = new Blake2s().ComputeHash(Convert.FromHexString(hexInput));
        Assert.That(actual.ToHexString(), Is.EqualTo(hexExpected));
    }

    public static IEnumerable<object[]> BasicTestCases => BlakeBasicTestCases.All().Select(x => new object[] { x.Message, x.Blake2s_256 });

    public static IEnumerable<object[]> OfficialTestCases => BlakeOfficialTestCases.Get("blake2s").Select(x => new object[] { x.HexMessage, x.HexHash });
}
