using System;
using System.Runtime.CompilerServices;

namespace acryptohashnet;

internal static class BlakeFunctions
{
    /*
    The G primitive function mixes two input words, "x" and "y", into
   four words indexed by "a", "b", "c", and "d" in the working vector
   v[0..15].  The full modified vector is returned.  The rotation
   constants (R1, R2, R3, R4) are given in Section 2.1.

       FUNCTION G( v[0..15], a, b, c, d, x, y )
       |
       |   v[a] := (v[a] + v[b] + x) mod 2**w
       |   v[d] := (v[d] ^ v[a]) >>> R1
       |   v[c] := (v[c] + v[d])     mod 2**w
       |   v[b] := (v[b] ^ v[c]) >>> R2
       |   v[a] := (v[a] + v[b] + y) mod 2**w
       |   v[d] := (v[d] ^ v[a]) >>> R3
       |   v[c] := (v[c] + v[d])     mod 2**w
       |   v[b] := (v[b] ^ v[c]) >>> R4
       |
       |   RETURN v[0..15]
       |
       END FUNCTION.

                      | BLAKE2b          | BLAKE2s          |
        --------------+------------------+------------------+
         Bits in word | w = 64           | w = 32           |
         Rounds in F  | r = 12           | r = 10           |
         Block bytes  | bb = 128         | bb = 64          |
         Hash bytes   | 1 <= nn <= 64    | 1 <= nn <= 32    |
         Key bytes    | 0 <= kk <= 64    | 0 <= kk <= 32    |
         Input bytes  | 0 <= ll < 2**128 | 0 <= ll < 2**64  |
        --------------+------------------+------------------+
         G Rotation   | (R1, R2, R3, R4) | (R1, R2, R3, R4) |
          constants = | (32, 24, 16, 63) | (16, 12,  8,  7) |
        --------------+------------------+------------------+
    */

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void G_64(ref ulong a, ref ulong b, ref ulong c, ref ulong d, ulong x, ulong y)
    {
        a += b + x;
        d = BitOperations.RotateRight(d ^ a, 32);

        c += d;
        b = BitOperations.RotateRight(b ^ c, 24);

        a += b + y;
        d = BitOperations.RotateRight(d ^ a, 16);

        c += d;
        b = BitOperations.RotateRight(b ^ c, 63);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void G_32(ref uint a, ref uint b, ref uint c, ref uint d, uint x, uint y)
    {
        a += b + x;
        d = BitOperations.RotateRight(d ^ a, 16);

        c += d;
        b = BitOperations.RotateRight(b ^ c, 12);

        a += b + y;
        d = BitOperations.RotateRight(d ^ a, 8);

        c += d;
        b = BitOperations.RotateRight(b ^ c, 7);
    }
}
