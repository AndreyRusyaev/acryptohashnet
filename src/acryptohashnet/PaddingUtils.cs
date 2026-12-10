using System;
using System.Numerics;

namespace acryptohashnet;

internal static class PaddingUtils
{
    public static void EnsureMessageLengthInBitsFitInNBytes(BigInteger messageLengthInBytes, int targetSizeInBytes)
    {
        BigInteger maxMessageLengthInBits = (BigInteger.One << (targetSizeInBytes << 3)) - 1;
        BigInteger maxMessageLengthInBytes = maxMessageLengthInBits >> 3;
        if (messageLengthInBytes > maxMessageLengthInBytes)
        {
            throw new InvalidOperationException(
                $"Message is too long to fit in byte[{targetSizeInBytes}]. Actual: {messageLengthInBytes}, Max supported: {maxMessageLengthInBytes} bytes.");
        }
    }
}