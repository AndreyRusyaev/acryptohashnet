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
public sealed class Blake2s : BlockHashAlgorithm
{
    private const int Blake2sBlockSize = 64;

    /* 
    IV[i] = floor(2**w * frac(sqrt(prime(i+1)))), where prime(i)
          is the i:th prime number ( 2, 3, 5, 7, 11, 13, 17, 19 )
          and sqrt(x) is the square root of x.
    */
    private static readonly uint[] IV = [
       0x6A09E667,
       0xBB67AE85,
       0x3C6EF372,
       0xA54FF53A,
       0x510E527F,
       0x9B05688C,
       0x1F83D9AB,
       0x5BE0CD19
    ];

    private readonly HashState state = new(IV);

    public Blake2s() : base(Blake2sBlockSize, 32)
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
        // padding = append zero bytes
        var padding = new byte[BlockSize];

        lastBlock.CopyTo(padding);

        return padding;
    }

    private void Compress(ReadOnlySpan<byte> block, BigInteger messageOffset, bool isFinal)
    {
        uint m0 = BinaryPrimitives.ReadUInt32LittleEndian(block);
        uint m1 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(4));
        uint m2 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(8));
        uint m3 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(12));
        uint m4 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(16));
        uint m5 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(20));
        uint m6 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(24));
        uint m7 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(28));
        uint m8 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(32));
        uint m9 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(36));
        uint m10 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(40));
        uint m11 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(44));
        uint m12 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(48));
        uint m13 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(52));
        uint m14 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(56));
        uint m15 = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(60));

        // Working vector: state || IV.
        uint v0 = state.A;
        uint v1 = state.B;
        uint v2 = state.C;
        uint v3 = state.D;
        uint v4 = state.E;
        uint v5 = state.F;
        uint v6 = state.G;
        uint v7 = state.H;
        uint v8 = IV[0];
        uint v9 = IV[1];
        uint v10 = IV[2];
        uint v11 = IV[3];
        uint v12 = IV[4];
        uint v13 = IV[5];
        uint v14 = IV[6];
        uint v15 = IV[7];

        if (messageOffset > uint.MaxValue)
        {
            v12 ^= (uint)(messageOffset & uint.MaxValue);
            v13 ^= (uint)((messageOffset >> 32) & uint.MaxValue);
        }
        else
        {
            v12 ^= (uint)messageOffset;
        }

        if (isFinal)
        {
            v14 ^= uint.MaxValue;
        }

        // Cryptographic mixing.
        BlakeFunctions.G_32(ref v0, ref v4, ref v8, ref v12, m0, m1);
        BlakeFunctions.G_32(ref v1, ref v5, ref v9, ref v13, m2, m3);
        BlakeFunctions.G_32(ref v2, ref v6, ref v10, ref v14, m4, m5);
        BlakeFunctions.G_32(ref v3, ref v7, ref v11, ref v15, m6, m7);
        BlakeFunctions.G_32(ref v0, ref v5, ref v10, ref v15, m8, m9);
        BlakeFunctions.G_32(ref v1, ref v6, ref v11, ref v12, m10, m11);
        BlakeFunctions.G_32(ref v2, ref v7, ref v8, ref v13, m12, m13);
        BlakeFunctions.G_32(ref v3, ref v4, ref v9, ref v14, m14, m15);

        BlakeFunctions.G_32(ref v0, ref v4, ref v8, ref v12, m14, m10);
        BlakeFunctions.G_32(ref v1, ref v5, ref v9, ref v13, m4, m8);
        BlakeFunctions.G_32(ref v2, ref v6, ref v10, ref v14, m9, m15);
        BlakeFunctions.G_32(ref v3, ref v7, ref v11, ref v15, m13, m6);
        BlakeFunctions.G_32(ref v0, ref v5, ref v10, ref v15, m1, m12);
        BlakeFunctions.G_32(ref v1, ref v6, ref v11, ref v12, m0, m2);
        BlakeFunctions.G_32(ref v2, ref v7, ref v8, ref v13, m11, m7);
        BlakeFunctions.G_32(ref v3, ref v4, ref v9, ref v14, m5, m3);

        BlakeFunctions.G_32(ref v0, ref v4, ref v8, ref v12, m11, m8);
        BlakeFunctions.G_32(ref v1, ref v5, ref v9, ref v13, m12, m0);
        BlakeFunctions.G_32(ref v2, ref v6, ref v10, ref v14, m5, m2);
        BlakeFunctions.G_32(ref v3, ref v7, ref v11, ref v15, m15, m13);
        BlakeFunctions.G_32(ref v0, ref v5, ref v10, ref v15, m10, m14);
        BlakeFunctions.G_32(ref v1, ref v6, ref v11, ref v12, m3, m6);
        BlakeFunctions.G_32(ref v2, ref v7, ref v8, ref v13, m7, m1);
        BlakeFunctions.G_32(ref v3, ref v4, ref v9, ref v14, m9, m4);

        BlakeFunctions.G_32(ref v0, ref v4, ref v8, ref v12, m7, m9);
        BlakeFunctions.G_32(ref v1, ref v5, ref v9, ref v13, m3, m1);
        BlakeFunctions.G_32(ref v2, ref v6, ref v10, ref v14, m13, m12);
        BlakeFunctions.G_32(ref v3, ref v7, ref v11, ref v15, m11, m14);
        BlakeFunctions.G_32(ref v0, ref v5, ref v10, ref v15, m2, m6);
        BlakeFunctions.G_32(ref v1, ref v6, ref v11, ref v12, m5, m10);
        BlakeFunctions.G_32(ref v2, ref v7, ref v8, ref v13, m4, m0);
        BlakeFunctions.G_32(ref v3, ref v4, ref v9, ref v14, m15, m8);

        BlakeFunctions.G_32(ref v0, ref v4, ref v8, ref v12, m9, m0);
        BlakeFunctions.G_32(ref v1, ref v5, ref v9, ref v13, m5, m7);
        BlakeFunctions.G_32(ref v2, ref v6, ref v10, ref v14, m2, m4);
        BlakeFunctions.G_32(ref v3, ref v7, ref v11, ref v15, m10, m15);
        BlakeFunctions.G_32(ref v0, ref v5, ref v10, ref v15, m14, m1);
        BlakeFunctions.G_32(ref v1, ref v6, ref v11, ref v12, m11, m12);
        BlakeFunctions.G_32(ref v2, ref v7, ref v8, ref v13, m6, m8);
        BlakeFunctions.G_32(ref v3, ref v4, ref v9, ref v14, m3, m13);

        BlakeFunctions.G_32(ref v0, ref v4, ref v8, ref v12, m2, m12);
        BlakeFunctions.G_32(ref v1, ref v5, ref v9, ref v13, m6, m10);
        BlakeFunctions.G_32(ref v2, ref v6, ref v10, ref v14, m0, m11);
        BlakeFunctions.G_32(ref v3, ref v7, ref v11, ref v15, m8, m3);
        BlakeFunctions.G_32(ref v0, ref v5, ref v10, ref v15, m4, m13);
        BlakeFunctions.G_32(ref v1, ref v6, ref v11, ref v12, m7, m5);
        BlakeFunctions.G_32(ref v2, ref v7, ref v8, ref v13, m15, m14);
        BlakeFunctions.G_32(ref v3, ref v4, ref v9, ref v14, m1, m9);

        BlakeFunctions.G_32(ref v0, ref v4, ref v8, ref v12, m12, m5);
        BlakeFunctions.G_32(ref v1, ref v5, ref v9, ref v13, m1, m15);
        BlakeFunctions.G_32(ref v2, ref v6, ref v10, ref v14, m14, m13);
        BlakeFunctions.G_32(ref v3, ref v7, ref v11, ref v15, m4, m10);
        BlakeFunctions.G_32(ref v0, ref v5, ref v10, ref v15, m0, m7);
        BlakeFunctions.G_32(ref v1, ref v6, ref v11, ref v12, m6, m3);
        BlakeFunctions.G_32(ref v2, ref v7, ref v8, ref v13, m9, m2);
        BlakeFunctions.G_32(ref v3, ref v4, ref v9, ref v14, m8, m11);

        BlakeFunctions.G_32(ref v0, ref v4, ref v8, ref v12, m13, m11);
        BlakeFunctions.G_32(ref v1, ref v5, ref v9, ref v13, m7, m14);
        BlakeFunctions.G_32(ref v2, ref v6, ref v10, ref v14, m12, m1);
        BlakeFunctions.G_32(ref v3, ref v7, ref v11, ref v15, m3, m9);
        BlakeFunctions.G_32(ref v0, ref v5, ref v10, ref v15, m5, m0);
        BlakeFunctions.G_32(ref v1, ref v6, ref v11, ref v12, m15, m4);
        BlakeFunctions.G_32(ref v2, ref v7, ref v8, ref v13, m8, m6);
        BlakeFunctions.G_32(ref v3, ref v4, ref v9, ref v14, m2, m10);

        BlakeFunctions.G_32(ref v0, ref v4, ref v8, ref v12, m6, m15);
        BlakeFunctions.G_32(ref v1, ref v5, ref v9, ref v13, m14, m9);
        BlakeFunctions.G_32(ref v2, ref v6, ref v10, ref v14, m11, m3);
        BlakeFunctions.G_32(ref v3, ref v7, ref v11, ref v15, m0, m8);
        BlakeFunctions.G_32(ref v0, ref v5, ref v10, ref v15, m12, m2);
        BlakeFunctions.G_32(ref v1, ref v6, ref v11, ref v12, m13, m7);
        BlakeFunctions.G_32(ref v2, ref v7, ref v8, ref v13, m1, m4);
        BlakeFunctions.G_32(ref v3, ref v4, ref v9, ref v14, m10, m5);

        BlakeFunctions.G_32(ref v0, ref v4, ref v8, ref v12, m10, m2);
        BlakeFunctions.G_32(ref v1, ref v5, ref v9, ref v13, m8, m4);
        BlakeFunctions.G_32(ref v2, ref v6, ref v10, ref v14, m7, m6);
        BlakeFunctions.G_32(ref v3, ref v7, ref v11, ref v15, m1, m5);
        BlakeFunctions.G_32(ref v0, ref v5, ref v10, ref v15, m15, m11);
        BlakeFunctions.G_32(ref v1, ref v6, ref v11, ref v12, m9, m14);
        BlakeFunctions.G_32(ref v2, ref v7, ref v8, ref v13, m3, m12);
        BlakeFunctions.G_32(ref v3, ref v4, ref v9, ref v14, m13, m0);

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
        public uint A;
        public uint B;
        public uint C;
        public uint D;
        public uint E;
        public uint F;
        public uint G;
        public uint H;

        public HashState(ReadOnlySpan<uint> iv)
        {
            Initialize(iv);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void Initialize(ReadOnlySpan<uint> iv)
        {
            A = iv[0] ^ 0x01010000 ^ 32;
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
            BinaryPrimitives.WriteUInt32LittleEndian(result, A);
            BinaryPrimitives.WriteUInt32LittleEndian(result.Slice(4), B);
            BinaryPrimitives.WriteUInt32LittleEndian(result.Slice(8), C);
            BinaryPrimitives.WriteUInt32LittleEndian(result.Slice(12), D);
            BinaryPrimitives.WriteUInt32LittleEndian(result.Slice(16), E);
            BinaryPrimitives.WriteUInt32LittleEndian(result.Slice(20), F);
            BinaryPrimitives.WriteUInt32LittleEndian(result.Slice(24), G);
            BinaryPrimitives.WriteUInt32LittleEndian(result.Slice(28), H);
        }
    }
}
