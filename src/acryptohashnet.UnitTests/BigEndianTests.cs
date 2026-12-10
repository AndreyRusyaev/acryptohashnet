using System;
using System.Linq;
using System.Numerics;

using NUnit.Framework;

namespace acryptohashnet.UnitTests
{
    [TestFixture]
    public class BigEndianTests
    {
        [Test]
        public void CopyBytesToUintsTest()
        {
            byte[] input = [0x12, 0x34, 0x56, 0x78, 0x78, 0x56, 0x34, 0x12];

            uint[] output = new uint[2];

            BigEndian.Copy(input, output);

            Assert.That(
                output,
                Is.EqualTo(new uint[] { 0x12345678, 0x78563412 }));
        }

        [Test]
        public void CopyUintsToBytesTest()
        {
            uint[] input = [0x12345678, 0x78563412];

            byte[] output = new byte[8];

            BigEndian.Copy(input, output);

            Assert.That(
                output,
                Is.EqualTo(new byte[] { 0x12, 0x34, 0x56, 0x78, 0x78, 0x56, 0x34, 0x12 }));
        }

        [Test]
        public void CopyBytesToUlongsTest()
        {
            byte[] input = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1, 0x1F, 0xED, 0xCB, 0xA9, 0x78, 0x56, 0x34, 0x12];

            ulong[] output = new ulong[2];

            BigEndian.Copy(input, output);

            Assert.That(
                output,
                Is.EqualTo(new ulong[] { 0x123456789ABCDEF1, 0x1FEDCBA978563412 }));
        }

        [Test]
        public void CopyUlongsToBytesTest()
        {
            ulong[] input = [0x123456789ABCDEF1, 0x1FEDCBA978563412];

            byte[] output = new byte[16];

            BigEndian.Copy(input, output);

            Assert.That(
                output,
                Is.EqualTo(new byte[] { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1, 0x1F, 0xED, 0xCB, 0xA9, 0x78, 0x56, 0x34, 0x12 }));
        }

        [Test]
        public void CopyBigIntegerToBytes()
        {
            var input = new BigInteger(
                [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1, 0x1F, 0xED, 0xCB, 0xA9, 0x78, 0x56, 0x34, 0x12],
                isUnsigned: true,
                isBigEndian: true);

            byte[] output = new byte[16];

            BigEndian.Copy(input, output);

            Assert.That(
                output,
                Is.EqualTo(new byte[] { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1, 0x1F, 0xED, 0xCB, 0xA9, 0x78, 0x56, 0x34, 0x12 }));
        }

        [Test]
        public void CopyBigIntegerToBytes_OversizedOutputCleared()
        {
            var input = new BigInteger(
                [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1],
                isUnsigned: true,
                isBigEndian: true);

            byte[] output = [.. Enumerable.Repeat<byte>(0xff, 16)];

            BigEndian.Copy(input, output);

            Assert.That(
                output,
                Is.EqualTo(new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1 }));
        }

        [Test]
        public void CopyBigIntegerToBytes_ThrowsOnEmptySpan()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => BigEndian.Copy(BigInteger.One, Span<byte>.Empty));
        }

        [Test]
        public void CopyBigIntegerToBytes_ThrowsOnNegativeInput()
        {
            BigInteger input = new BigInteger(-1);

            byte[] bytes = new byte[8];

            Assert.Throws<ArgumentOutOfRangeException>(() => BigEndian.Copy(input, bytes));
        }

        // 2^64 needs nine bytes, one more than the 8-byte field can hold
        [TestCase(8)]
        // 2^128 needs seventeen bytes, one more than the 16-byte field can hold
        [TestCase(16)]
        [Test]
        public void CopyBigIntegerToBytes_ThrowsOnOverflow(int sizeInBytes)
        {
            BigInteger input = BigInteger.One << (sizeInBytes * 8);

            byte[] bytes = new byte[sizeInBytes];

            Assert.Throws<ArgumentOutOfRangeException>(() => BigEndian.Copy(input, bytes));
        }
    }
}
