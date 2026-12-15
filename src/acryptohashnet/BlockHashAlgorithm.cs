using System;
using System.Diagnostics;
using System.Numerics;
using System.Security.Cryptography;

namespace acryptohashnet;

/// <summary>
/// Represents the base class from which all implementation of block hash algorithms must derive.
/// </summary>
public abstract class BlockHashAlgorithm : HashAlgorithm
{
    private readonly byte[] lastBlock;

    private int lastBlockLength;

    private BigInteger messageOffset;

    /// <summary>
    /// Block hash algorithm ctor.
    /// </summary>
    /// <param name="blockSizeInBytes">size of the block for algorithm in bytes</param>
    /// <param name="paddingType">padding type of algorithm. Default: <see cref="PaddingType.Custom"/></param>
    public BlockHashAlgorithm(int blockSizeInBytes, PaddingType paddingType = PaddingType.Custom)
        : this(blockSizeInBytes, blockSizeInBytes, paddingType)
    {
    }

    /// <summary>
    /// Block hash algorithm ctor.
    /// </summary>
    /// <param name="blockSizeInBytes">size of the block for algorithm in bytes</param>
    /// <param name="hashSizeInBytes">hash size for algorithm in bytes</param>
    /// <param name="paddingType">padding type of algorithm. Default: <see cref="PaddingType.Custom"/></param>
    public BlockHashAlgorithm(int blockSizeInBytes, int hashSizeInBytes, PaddingType paddingType = PaddingType.Custom)
    {
        if (blockSizeInBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(blockSizeInBytes), blockSizeInBytes, "Block size must be greater than zero.");
        }

        if (blockSizeInBytes > int.MaxValue >> 3)
        {
            throw new ArgumentOutOfRangeException(nameof(blockSizeInBytes), blockSizeInBytes, $"Block size must not exceed {int.MaxValue >> 3} bytes to fit the hash size in an Int32.");
        }

        if (hashSizeInBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(hashSizeInBytes), hashSizeInBytes, "Hash size must be greater than zero.");
        }

        if (hashSizeInBytes > int.MaxValue >> 3)
        {
            throw new ArgumentOutOfRangeException(nameof(hashSizeInBytes), hashSizeInBytes, $"Hash size must not exceed {int.MaxValue >> 3} bytes to fit the hash size in an Int32.");
        }

        BlockSize = blockSizeInBytes;
        PaddingType = paddingType;
        HashSizeValue = hashSizeInBytes << 3;

        lastBlock = new byte[BlockSize];
    }

    /// <summary>
    /// Size of algorithm block in bytes.
    /// </summary>
    public int BlockSize { get; private set; }

    /// <summary>
    /// Padding mode used by generated padding; PaddingType.Custom requires an override of '<see cref="GeneratePaddingBlocks"/>' method.
    /// </summary>
    public PaddingType PaddingType { get; private set; }

    /// <summary>
    /// Initialization algorithm variables.
    /// </summary>
    public override void Initialize()
    {
        messageOffset = 0;
        lastBlock.AsSpan().Clear();
        lastBlockLength = 0;
    }

    /// <summary>
    /// Processing block of bytes (size is @BlockSize).
    /// </summary>
    /// <param name="block">block of bytes</param>
    /// <param name="messageOffset">Processed message offset</param>
    protected abstract void ProcessBlock(ReadOnlySpan<byte> block, BigInteger messageOffset);

    /// <summary>
    /// Generate padding blocks for hash algorithm
    /// </summary>
    /// <param name="lastBlock">last unaligned block that should be padded</param>
    /// <param name="messageLength">message length in bytes</param>
    /// <returns></returns>
    protected virtual byte[] GeneratePaddingBlocks(ReadOnlySpan<byte> lastBlock, BigInteger messageLength)
    {
        switch (PaddingType)
        {
            case PaddingType.Custom:
                throw new InvalidOperationException("Custom padding type should override GeneratePaddingBlocks method.");
            case PaddingType.OneZeroFillAnd8BytesMessageLengthLittleEndian:
                return GenerateOneZeroFillAnd8BytesMessageLengthLittleEndianPadding(lastBlock, messageLength);
            case PaddingType.OneZeroFillAnd8BytesMessageLengthBigEndian:
                return GenerateOneZeroFillAnd8BytesMessageLengthBigEndianPadding(lastBlock, messageLength);
            case PaddingType.OneZeroFillAnd16BytesMessageLengthBigEndian:
                return GenerateOneZeroFillAnd16BytesMessageLengthBigEndianPadding(lastBlock, messageLength);
            default:
                throw new InvalidOperationException($"Unsupported padding type '{PaddingType}'.");
        }
    }

    /// <summary>
    /// Processing final block.
    /// </summary>
    /// <param name="lastBlock">last block to process</param>
    /// <param name="messageLength">message length in bytes</param>
    protected virtual void ProcessFinalBlock(ReadOnlySpan<byte> lastBlock, BigInteger messageLength)
    {
        ProcessBlock(lastBlock, messageLength);
    }

    /// <summary>
    /// Writes the finalized message digest into destination.
    /// </summary>
    /// <param name="destination">Destination span.</param>
    protected abstract void WriteDigest(Span<byte> destination);

    /// <summary>
    /// Main hash procedure.
    /// </summary>
    /// <param name="array">byte array</param>
    /// <param name="ibStart">offset in array</param>
    /// <param name="cbSize">length of block for processing</param>
    protected sealed override void HashCore(byte[] array, int ibStart, int cbSize)
    {
        if (cbSize == 0)
        {
            return;
        }

        if (lastBlockLength > 0)
        {
            int lastBlockRemaining = BlockSize - lastBlockLength;
            if (cbSize > lastBlockRemaining)
            {
                array.AsSpan(ibStart, lastBlockRemaining).CopyTo(lastBlock.AsSpan(lastBlockLength));

                messageOffset += BlockSize;
                ProcessBlock(lastBlock, messageOffset);

                ibStart += lastBlockRemaining;
                cbSize -= lastBlockRemaining;

                lastBlockLength = 0;
            }
        }

        while (cbSize > BlockSize)
        {
            messageOffset += BlockSize;
            ProcessBlock(array.AsSpan(ibStart, BlockSize), messageOffset);

            ibStart += BlockSize;
            cbSize -= BlockSize;
        }

        if (cbSize > 0)
        {
            array.AsSpan(ibStart, cbSize).CopyTo(lastBlock.AsSpan(lastBlockLength));
            lastBlockLength += cbSize;
        }
    }

    protected sealed override byte[] HashFinal()
    {
        Debug.Assert(lastBlockLength <= lastBlock.Length, "lastBlockLength <= lastBlock.Length");

        messageOffset += lastBlockLength;

        var padding = GeneratePaddingBlocks(lastBlock.AsSpan(0, lastBlockLength), messageOffset);
        if (padding is null || padding.Length < BlockSize || padding.Length % BlockSize != 0)
        {
            throw new InvalidOperationException(
                $"{GetType().Name}.{nameof(GeneratePaddingBlocks)} must return a multiple of BlockSize ({BlockSize}) bytes.");
        }

        for (int ii = 0; ii < padding.Length - BlockSize; ii += BlockSize)
        {
            ProcessBlock(padding.AsSpan(ii, BlockSize), messageOffset);
        }

        ProcessFinalBlock(padding.AsSpan(padding.Length - BlockSize, BlockSize), messageOffset);

        var digest = new byte[HashSizeValue >> 3];
        WriteDigest(digest);
        return digest;
    }

    private byte[] GenerateOneZeroFillAnd8BytesMessageLengthLittleEndianPadding(ReadOnlySpan<byte> lastBlock, BigInteger messageLength)
    {
        // padding = 0x80 marker + zeros + 8-byte little-endian message length in bits (minimal size = 9 bytes)
        const int messageLengthBlockSize = 8;

        PaddingUtils.EnsureMessageLengthInBitsFitInNBytes(messageLength, messageLengthBlockSize);

        var paddingBlocks = lastBlock.Length + messageLengthBlockSize >= BlockSize ? 2 : 1;
        var padding = new byte[paddingBlocks * BlockSize];

        lastBlock.CopyTo(padding);

        padding[lastBlock.Length] = 0x80;

        LittleEndian.Copy(messageLength << 3, padding.AsSpan(padding.Length - messageLengthBlockSize));

        return padding;
    }

    private byte[] GenerateOneZeroFillAnd8BytesMessageLengthBigEndianPadding(ReadOnlySpan<byte> lastBlock, BigInteger messageLength)
    {
        // padding = 0x80 marker + zeros + 8-byte big-endian message length in bits (minimal size = 9 bytes)
        const int messageLengthBlockSize = 8;

        PaddingUtils.EnsureMessageLengthInBitsFitInNBytes(messageLength, messageLengthBlockSize);

        var paddingBlocks = lastBlock.Length + messageLengthBlockSize >= BlockSize ? 2 : 1;
        var padding = new byte[paddingBlocks * BlockSize];

        lastBlock.CopyTo(padding);

        padding[lastBlock.Length] = 0x80;

        BigEndian.Copy(messageLength << 3, padding.AsSpan(padding.Length - messageLengthBlockSize));

        return padding;
    }

    private byte[] GenerateOneZeroFillAnd16BytesMessageLengthBigEndianPadding(ReadOnlySpan<byte> lastBlock, BigInteger messageLength)
    {
        // padding = 0x80 marker + zeros + 16-byte big-endian message length in bits (minimal size = 17 bytes)
        const int messageLengthBlockSize = 16;

        PaddingUtils.EnsureMessageLengthInBitsFitInNBytes(messageLength, messageLengthBlockSize);

        var paddingBlocks = lastBlock.Length + messageLengthBlockSize >= BlockSize ? 2 : 1;
        var padding = new byte[paddingBlocks * BlockSize];

        lastBlock.CopyTo(padding);

        padding[lastBlock.Length] = 0x80;

        var messageLengthInBits = messageLength << 3; // * 8 bit per byte
        BigEndian.Copy(messageLengthInBits, padding.AsSpan(padding.Length - messageLengthBlockSize));

        return padding;
    }
}
