using System;
using System.Numerics;

namespace acryptohashnet;

/// <summary>
/// Defined by 'Keccak implementation overview' article
/// by Guido Bertoni, Joan Daeme, Michaël Peeters, Gilles Van Assche and Ronny Van Keer.
/// https://keccak.team/keccak.html
/// </summary>
public sealed class Keccak224 : BlockHashAlgorithm
{
    private readonly ulong[] state = new ulong[25];

    public Keccak224() : base(144, 28)
    {
    }

    public override void Initialize()
    {
        base.Initialize();
        state.AsSpan().Clear();
    }

    protected override void ProcessBlock(ReadOnlySpan<byte> block, BigInteger messageOffset)
    {
        for (int ii = 0; ii < BlockSize / 8; ii += 1)
        {
            state[ii] ^= LittleEndian.ToUInt64(block.Slice(ii * 8, 8));
        }

        Keccak.Permute(state);
    }

    protected override void WriteDigest(Span<byte> destination)
    {
        LittleEndian.Copy(state.AsSpan(0, 3), destination);
        LittleEndian.Copy((uint)(state[3] & 0x00000000FFFFFFFF), destination.Slice(24, 4));
    }

    protected override byte[] GeneratePaddingBlocks(ReadOnlySpan<byte> lastBlock, BigInteger messageLength)
    {
        var padding = new byte[(lastBlock.Length < BlockSize ? 1 : 2) * BlockSize];
        lastBlock.CopyTo(padding);

        padding[lastBlock.Length] = 0x01;    // 0000 0001
        padding[padding.Length - 1] |= 0x80; // 1000 0000

        return padding;
    }
}
