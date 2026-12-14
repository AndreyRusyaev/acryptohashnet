using System;
using System.Numerics;

namespace acryptohashnet;

/// <summary>
/// Defined by rfc7693: The BLAKE2 Cryptographic Hash and Message Authentication Code (MAC)
/// https://www.rfc-editor.org/info/rfc7693/
/// Designed by Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn, and Christian Winnerlein.
/// </summary>
public sealed class Blake2b : BlockHashAlgorithm
{
    private const int Blake2bBlockSize = 128;

    /* 
    IV[i] = floor(2**w * frac(sqrt(prime(i+1)))), where prime(i)
          is the i:th prime number ( 2, 3, 5, 7, 11, 13, 17, 19 )
          and sqrt(x) is the square root of x.
    */
    private static readonly ulong[] IV = [
        0x6A09E667F3BCC908UL,
        0xBB67AE8584CAA73BUL,
        0x3C6EF372FE94F82BUL,
        0xA54FF53A5F1D36F1UL,
        0x510E527FADE682D1UL,
        0x9B05688C2B3E6C1FUL,
        0x1F83D9ABFB41BD6BUL,
        0x5BE0CD19137E2179UL
    ];

    private static readonly byte[][] Sigma = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
    ];

    // working vector v
    private readonly ulong[] state = new ulong[8];

    private readonly ulong[] v = new ulong[16];

    private readonly ulong[] buffer = new ulong[16];

    public Blake2b() : base(Blake2bBlockSize)
    {
        HashSizeValue = 512;
        Initialize();
    }

    public override void Initialize()
    {
        base.Initialize();

        Array.Copy(IV, state, IV.Length);

        state[0] ^= 0x01010000UL ^ 64UL;
    }

    protected override void ProcessBlock(ReadOnlySpan<byte> block, BigInteger messageOffset)
    {
        Compress(block, messageOffset, false);
    }

    protected override byte[] ProcessFinalBlock(ReadOnlySpan<byte> block, BigInteger messageOffset)
    {
        Compress(block, messageOffset, true);
        return ProcessFinalBlock();
    }

    protected override byte[] ProcessFinalBlock()
    {
        return LittleEndian.ToByteArray(state);
    }

    protected override byte[] GeneratePaddingBlocks(ReadOnlySpan<byte> lastBlock, BigInteger messageLength)
    {
        // padding = just append zero bytes if block less than BlockSize
        var padding = new byte[BlockSize];

        lastBlock.CopyTo(padding);

        return padding;
    }

    private void Compress(ReadOnlySpan<byte> block, BigInteger messageOffset, bool isFinal)
    {
        LittleEndian.Copy(block, buffer.AsSpan());

        for (int index = 0; index < v.Length / 2; index += 1)
        {
            v[index] = state[index];
            v[index + 8] = IV[index];
        }

        v[12] ^= (ulong)messageOffset;
        v[13] ^= (ulong)(messageOffset >> 64);

        if (isFinal)
        {
            v[14] ^= ulong.MaxValue;
        }

        // Cryptographic mixing
        for (int round = 0; round < 12; round += 1)
        {
            // Message word selection permutation for this round.
            var schedule = Sigma[round % 10];

            BlakeFunctions.G_64(v, 0, 4, 8, 12, buffer[schedule[0]], buffer[schedule[1]]);
            BlakeFunctions.G_64(v, 1, 5, 9, 13, buffer[schedule[2]], buffer[schedule[3]]);
            BlakeFunctions.G_64(v, 2, 6, 10, 14, buffer[schedule[4]], buffer[schedule[5]]);
            BlakeFunctions.G_64(v, 3, 7, 11, 15, buffer[schedule[6]], buffer[schedule[7]]);

            BlakeFunctions.G_64(v, 0, 5, 10, 15, buffer[schedule[8]], buffer[schedule[9]]);
            BlakeFunctions.G_64(v, 1, 6, 11, 12, buffer[schedule[10]], buffer[schedule[11]]);
            BlakeFunctions.G_64(v, 2, 7, 8, 13, buffer[schedule[12]], buffer[schedule[13]]);
            BlakeFunctions.G_64(v, 3, 4, 9, 14, buffer[schedule[14]], buffer[schedule[15]]);
        }

        // XOR the two halves.
        for (int index = 0; index < v.Length / 2; index += 1)
        {
            state[index] ^= v[index] ^ v[index + 8];
        }
    }
}
