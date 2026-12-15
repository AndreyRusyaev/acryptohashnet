using System;
using System.Collections.Generic;
using System.Linq;

using NUnit.Framework;

namespace acryptohashnet.UnitTests;

[TestFixture]
public class Blake2bTests
{
    [TestCaseSource(nameof(BasicTestCases))]
    public void Validate_BasicTestCase(string input, string hexExpected)
    {
        var actual = new Blake2b().ComputeHash(input.GetUtf8Bytes());
        Assert.That(actual.ToHexString(), Is.EqualTo(hexExpected));
    }

    [TestCaseSource(nameof(OfficialTestCases))]
    public void Validate_OfficialTestCase(string hexInput, string hexExpected)
    {
        var actual = new Blake2b().ComputeHash(Convert.FromHexString(hexInput));
        Assert.That(actual.ToHexString(), Is.EqualTo(hexExpected));
    }

    public static IEnumerable<object[]> BasicTestCases => BlakeBasicTestCases.All().Select(x => new object[] { x.Message, x.Blake2b_512 });

    public static IEnumerable<object[]> OfficialTestCases => BlakeOfficialTestCases.Get("blake2b").Select(x => new object[] { x.HexMessage, x.HexHash });
}
