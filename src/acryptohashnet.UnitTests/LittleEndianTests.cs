using System;
using System.Linq;
using System.Numerics;

using NUnit.Framework;

namespace acryptohashnet.UnitTests
{
    [TestFixture]
    public class LittleEndianTests
    {
        [Test]
        public void CopyBytesToUintsTest()
        {
            byte[] input = [0x12, 0x34, 0x56, 0x78, 0x78, 0x56, 0x34, 0x12];

            uint[] output = new uint[2];

            LittleEndian.Copy(input, output);

            Assert.That(
                output,
                Is.EqualTo(new uint[] { 0x78563412, 0x12345678 }));
        }

        [Test]
        public void CopyUintsToBytesTest()
        {
            uint[] input = [0x12345678, 0x78563412];

            byte[] output = new byte[8];

            LittleEndian.Copy(input, output);

            Assert.That(
                output,
                Is.EqualTo(new byte[] { 0x78, 0x56, 0x34, 0x12, 0x12, 0x34, 0x56, 0x78 }));
        }

        [Test]
        public void CopyBytesToUlongsTest()
        {
            byte[] input = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1, 0x1F, 0xED, 0xCB, 0xA9, 0x78, 0x56, 0x34, 0x12];

            ulong[] output = new ulong[2];

            LittleEndian.Copy(input, output);

            Assert.That(
                output,
                Is.EqualTo(new ulong[] { 0xF1DEBC9A78563412, 0x12345678A9CBED1F }));
        }

        [Test]
        public void CopyUlongsToBytesTest()
        {
            ulong[] input = [0x123456789ABCDEF1, 0x1FEDCBA978563412];

            byte[] output = new byte[16];

            LittleEndian.Copy(input, output);

            Assert.That(
                output,
                Is.EqualTo(new byte[] { 0xF1, 0xDE, 0xBC, 0x9A, 0x78, 0x56, 0x34, 0x12, 0x12, 0x34, 0x56, 0x78, 0xA9, 0xCB, 0xED, 0x1F }));
        }

        [Test]
        public void CopyBigIntegerToBytes()
        {
            var input = new BigInteger(
                [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1, 0x1F, 0xED, 0xCB, 0xA9, 0x78, 0x56, 0x34, 0x12],
                isUnsigned: true,
                isBigEndian: false);

            byte[] output = new byte[16];

            LittleEndian.Copy(input, output);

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
                isBigEndian: false);

            byte[] output = [.. Enumerable.Repeat<byte>(0xff, 16)];

            LittleEndian.Copy(input, output);

            Assert.That(
                output,
                Is.EqualTo(new byte[] { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1, 0, 0, 0, 0, 0, 0, 0, 0 }));
        }

        [Test]
        public void CopyBigIntegerToBytes_ThrowsOnEmptySpan()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => LittleEndian.Copy(BigInteger.One, Span<byte>.Empty));
        }

        [Test]
        public void CopyBigIntegerToBytes_ThrowsOnNegativeInput()
        {
            BigInteger input = new BigInteger(-1);

            byte[] bytes = new byte[8];

            Assert.Throws<ArgumentOutOfRangeException>(() => LittleEndian.Copy(input, bytes));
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

            Assert.Throws<ArgumentOutOfRangeException>(() => LittleEndian.Copy(input, bytes));
        }
    }
}
