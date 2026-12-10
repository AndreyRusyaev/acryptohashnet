using System.Runtime.CompilerServices;

namespace acryptohashnet;

internal static class HavalFunctions
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F1(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return x1 & (x0 ^ x4) ^ x2 & x5 ^ x3 & x6 ^ x0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F2(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return x2 & (x1 & ~x3 ^ x4 & x5 ^ x6 ^ x0) ^ x4 & (x1 ^ x5) ^ x3 & x5 ^ x0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F3(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return x3 & (x1 & x2 ^ x6 ^ x0) ^ x1 & x4 ^ x2 & x5 ^ x0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F4(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return x4 & (x5 & ~x2 ^ x3 & ~x6 ^ x1 ^ x6 ^ x0) ^ x3 & (x1 & x2 ^ x5 ^ x6) ^ x2 & x6 ^ x0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F5(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return x0 & (x1 & x2 & x3 ^ ~x5) ^ x1 & x4 ^ x2 & x5 ^ x3 & x6;
    }

    // pass 3
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F1phi3(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F1(x1, x0, x3, x5, x6, x2, x4);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F2phi3(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F2(x4, x2, x1, x0, x5, x3, x6);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F3phi3(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F3(x6, x1, x2, x3, x4, x5, x0);
    }

    // pass 4
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F1phi4(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F1(x2, x6, x1, x4, x5, x3, x0);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F2phi4(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F2(x3, x5, x2, x0, x1, x6, x4);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F3phi4(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F3(x1, x4, x3, x6, x0, x2, x5);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F4phi4(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F4(x6, x4, x0, x5, x2, x1, x3);
    }

    // pass 5
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F1phi5(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F1(x3, x4, x1, x0, x5, x2, x6);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F2phi5(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F2(x6, x2, x1, x0, x3, x4, x5);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F3phi5(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F3(x2, x6, x0, x4, x3, x1, x5);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F4phi5(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F4(x1, x5, x3, x2, x0, x4, x6);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint F5phi5(uint x6, uint x5, uint x4, uint x3, uint x2, uint x1, uint x0)
    {
        return F5(x2, x5, x0, x6, x4, x3, x1);
    }
}
