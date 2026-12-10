using System;
using System.Numerics;

namespace acryptohashnet
{
    /// <summary>
    /// Tiger: A Fast New Cryptographic Hash Function (Designed in 1995)
    /// by Eli Biham & Ross Anderson
    /// https://www.cs.technion.ac.il/~biham/Reports/Tiger/
    /// </summary>
    public sealed class Tiger : TigerBase
    {
        public Tiger() : base()
        {
        }

        protected override byte[] GeneratePaddingBlocks(ReadOnlySpan<byte> lastBlock, BigInteger messageLength)
        {
            // padding = 0x01 byte marker + zeros + 8-byte little-endian message length in bits (minimal size = 9 bytes)
            var messageLengthBlockSize = 8;

            EnsureMessageLengthInBitsFitInNBytes(messageLength, messageLengthBlockSize);

            var paddingBlocks = lastBlock.Length + messageLengthBlockSize >= BlockSizeValue ? 2 : 1;
            var padding = new byte[paddingBlocks * BlockSizeValue];

            lastBlock.CopyTo(padding);

            padding[lastBlock.Length] = 0x01;

            LittleEndian.Copy(messageLength << 3, padding.AsSpan(padding.Length - messageLengthBlockSize));

            return padding;
        }
    }
}
