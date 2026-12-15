using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;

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

    private readonly HashState state = new(IV);

    public Blake2b() : base(Blake2bBlockSize, 64)
    {
    }

    public override void Initialize()
    {
        base.Initialize();

        state.Initialize(IV);
    }

    protected override void ProcessBlock(ReadOnlySpan<byte> block, BigInteger messageOffset)
    {
        Compress(block, messageOffset, false);
    }

    protected override void ProcessFinalBlock(ReadOnlySpan<byte> lastBlock, BigInteger messageLength)
    {
        Compress(lastBlock, messageLength, true);
    }

    protected override void WriteDigest(Span<byte> destination)
    {
        state.CopyTo(destination);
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
        ulong m0 = BinaryPrimitives.ReadUInt64LittleEndian(block);
        ulong m1 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(8));
        ulong m2 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(16));
        ulong m3 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(24));
        ulong m4 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(32));
        ulong m5 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(40));
        ulong m6 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(48));
        ulong m7 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(56));
        ulong m8 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(64));
        ulong m9 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(72));
        ulong m10 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(80));
        ulong m11 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(88));
        ulong m12 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(96));
        ulong m13 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(104));
        ulong m14 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(112));
        ulong m15 = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(120));

        // Working vector: state || IV.
        ulong v0 = state.A;
        ulong v1 = state.B;
        ulong v2 = state.C;
        ulong v3 = state.D;
        ulong v4 = state.E;
        ulong v5 = state.F;
        ulong v6 = state.G;
        ulong v7 = state.H;
        ulong v8 = IV[0];
        ulong v9 = IV[1];
        ulong v10 = IV[2];
        ulong v11 = IV[3];
        ulong v12 = IV[4];
        ulong v13 = IV[5];
        ulong v14 = IV[6];
        ulong v15 = IV[7];

        if (messageOffset > ulong.MaxValue)
        {
            v12 ^= (ulong)(messageOffset & ulong.MaxValue);
            v13 ^= (ulong)((messageOffset >> 64) & ulong.MaxValue);
        }
        else
        {
            v12 ^= (ulong)messageOffset;
        }

        if (isFinal)
        {
            v14 ^= ulong.MaxValue;
        }

        // Cryptographic mixing.
        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m0, m1);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m2, m3);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m4, m5);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m6, m7);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m8, m9);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m10, m11);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m12, m13);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m14, m15);

        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m14, m10);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m4, m8);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m9, m15);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m13, m6);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m1, m12);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m0, m2);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m11, m7);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m5, m3);

        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m11, m8);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m12, m0);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m5, m2);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m15, m13);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m10, m14);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m3, m6);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m7, m1);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m9, m4);

        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m7, m9);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m3, m1);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m13, m12);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m11, m14);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m2, m6);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m5, m10);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m4, m0);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m15, m8);

        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m9, m0);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m5, m7);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m2, m4);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m10, m15);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m14, m1);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m11, m12);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m6, m8);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m3, m13);

        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m2, m12);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m6, m10);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m0, m11);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m8, m3);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m4, m13);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m7, m5);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m15, m14);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m1, m9);

        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m12, m5);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m1, m15);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m14, m13);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m4, m10);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m0, m7);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m6, m3);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m9, m2);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m8, m11);

        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m13, m11);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m7, m14);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m12, m1);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m3, m9);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m5, m0);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m15, m4);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m8, m6);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m2, m10);

        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m6, m15);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m14, m9);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m11, m3);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m0, m8);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m12, m2);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m13, m7);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m1, m4);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m10, m5);

        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m10, m2);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m8, m4);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m7, m6);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m1, m5);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m15, m11);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m9, m14);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m3, m12);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m13, m0);

        // Rounds 10 and 11 reuse the sigma rows of rounds 0 and 1.
        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m0, m1);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m2, m3);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m4, m5);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m6, m7);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m8, m9);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m10, m11);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m12, m13);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m14, m15);

        BlakeFunctions.G_64(ref v0, ref v4, ref v8, ref v12, m14, m10);
        BlakeFunctions.G_64(ref v1, ref v5, ref v9, ref v13, m4, m8);
        BlakeFunctions.G_64(ref v2, ref v6, ref v10, ref v14, m9, m15);
        BlakeFunctions.G_64(ref v3, ref v7, ref v11, ref v15, m13, m6);
        BlakeFunctions.G_64(ref v0, ref v5, ref v10, ref v15, m1, m12);
        BlakeFunctions.G_64(ref v1, ref v6, ref v11, ref v12, m0, m2);
        BlakeFunctions.G_64(ref v2, ref v7, ref v8, ref v13, m11, m7);
        BlakeFunctions.G_64(ref v3, ref v4, ref v9, ref v14, m5, m3);

        // XOR the two halves.
        state.A ^= v0 ^ v8;
        state.B ^= v1 ^ v9;
        state.C ^= v2 ^ v10;
        state.D ^= v3 ^ v11;
        state.E ^= v4 ^ v12;
        state.F ^= v5 ^ v13;
        state.G ^= v6 ^ v14;
        state.H ^= v7 ^ v15;
    }

    private sealed class HashState
    {
        public ulong A;
        public ulong B;
        public ulong C;
        public ulong D;
        public ulong E;
        public ulong F;
        public ulong G;
        public ulong H;

        public HashState(ReadOnlySpan<ulong> iv)
        {
            Initialize(iv);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void Initialize(ReadOnlySpan<ulong> iv)
        {
            A = iv[0] ^ 0x01010000UL ^ 64UL;
            B = iv[1];
            C = iv[2];
            D = iv[3];
            E = iv[4];
            F = iv[5];
            G = iv[6];
            H = iv[7];
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void CopyTo(Span<byte> result)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(result, A);
            BinaryPrimitives.WriteUInt64LittleEndian(result.Slice(8), B);
            BinaryPrimitives.WriteUInt64LittleEndian(result.Slice(16), C);
            BinaryPrimitives.WriteUInt64LittleEndian(result.Slice(24), D);
            BinaryPrimitives.WriteUInt64LittleEndian(result.Slice(32), E);
            BinaryPrimitives.WriteUInt64LittleEndian(result.Slice(40), F);
            BinaryPrimitives.WriteUInt64LittleEndian(result.Slice(48), G);
            BinaryPrimitives.WriteUInt64LittleEndian(result.Slice(56), H);
        }
    }
}
