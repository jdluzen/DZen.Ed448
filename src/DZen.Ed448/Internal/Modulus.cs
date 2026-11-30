using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace DZen.Ed448.Internal;

[InlineArray(7)]
internal struct Number
{
    private ulong element;
}

// Canonical Montgomery residues. All arithmetic loops depend only on public
// modulus sizes; powers branch only on public, fixed exponents.
internal sealed class Modulus
{
    internal readonly int Count;
    internal readonly Number Prime;
    internal readonly Number One;
    private readonly Number r2;
    private readonly ulong negativeInverse;

    internal Modulus(string hex)
    {
        byte[] bytes = Convert.FromHexString(hex);
        Count = bytes.Length / 8;
        if (Count < 1 || Count > 7 || bytes.Length != Count * 8 || (bytes[^1] & 1) == 0)
            throw new ArgumentException("Expected an odd, whole-limb modulus.", nameof(hex));
        Prime = ReadRaw(bytes, false);
        ulong inverse = 1;
        for (int i = 0; i < 6; i++) inverse *= 2 - Prime[0] * inverse;
        negativeInverse = 0UL - inverse;
        Number value = default;
        value[0] = 1;
        for (int i = 0; i < Count * 128; i++) value = Add(value, value);
        r2 = value;
        Number one = default;
        one[0] = 1;
        One = Multiply(one, r2);
    }

    private Number ReadRaw(ReadOnlySpan<byte> bytes, bool littleEndian)
    {
        Number result = default;
        for (int i = 0; i < Math.Min(bytes.Length, Count * 8); i++)
            result[i / 8] |= (ulong)bytes[littleEndian ? i : bytes.Length - i - 1] << (8 * (i % 8));
        return result;
    }

    internal bool TryRead(ReadOnlySpan<byte> bytes, bool littleEndian, out Number result)
    {
        Number raw = ReadRaw(bytes, littleEndian);
        ulong overflow = 0;
        for (int i = Count * 8; i < bytes.Length; i++)
            overflow |= bytes[littleEndian ? i : bytes.Length - i - 1];
        SubtractRaw(raw, Prime, out ulong borrow);
        ulong valid = borrow & ZeroBit(overflow);
        result = Choose(default, Multiply(raw, r2), valid);
        return valid == 1;
    }

    internal Number FromUInt64(ulong x)
    {
        Number value = default;
        value[0] = x;
        return Multiply(value, r2);
    }

    internal void Write(Number value, Span<byte> bytes, bool littleEndian)
    {
        Number one = default;
        one[0] = 1;
        Number raw = Multiply(value, one);
        for (int i = 0; i < bytes.Length; i++)
            bytes[littleEndian ? i : bytes.Length - i - 1] = i < Count * 8 ? (byte)(raw[i / 8] >> (8 * (i % 8))) : (byte)0;
        raw = default;
    }

    internal Number Reduce(ReadOnlySpan<byte> bytes, bool littleEndian)
    {
        Number value = default;
        Number radix = FromUInt64(256);
        for (int i = 0; i < bytes.Length; i++)
            value = Add(Multiply(value, radix), FromUInt64(bytes[littleEndian ? bytes.Length - i - 1 : i]));
        return value;
    }

    private Number SubtractRaw(Number a, Number b, out ulong borrow)
    {
        Number result = default;
        borrow = 0;
        for (int i = 0; i < Count; i++)
        {
            UInt128 difference = (UInt128)a[i] - b[i] - borrow;
            result[i] = (ulong)difference;
            borrow = (ulong)(difference >> 127);
        }
        return result;
    }

    internal Number Add(Number a, Number b)
    {
        Number sum = default;
        ulong carry = 0;
        for (int i = 0; i < Count; i++)
        {
            UInt128 value = (UInt128)a[i] + b[i] + carry;
            sum[i] = (ulong)value;
            carry = (ulong)(value >> 64);
        }
        Number reduced = SubtractRaw(sum, Prime, out ulong borrow);
        return Choose(sum, reduced, carry | (borrow ^ 1));
    }

    internal Number Subtract(Number a, Number b)
    {
        Number difference = SubtractRaw(a, b, out ulong borrow);
        ulong mask = 0UL - borrow;
        ulong carry = 0;
        for (int i = 0; i < Count; i++)
        {
            UInt128 value = (UInt128)difference[i] + (Prime[i] & mask) + carry;
            difference[i] = (ulong)value;
            carry = (ulong)(value >> 64);
        }
        return difference;
    }

    internal Number Multiply(Number a, Number b)
    {
        Span<ulong> t = stackalloc ulong[16];
        t.Clear();
        for (int i = 0; i < Count; i++)
        {
            ulong carry = 0;
            for (int j = 0; j < Count; j++)
            {
                UInt128 value = (UInt128)a[i] * b[j] + t[i + j] + carry;
                t[i + j] = (ulong)value;
                carry = (ulong)(value >> 64);
            }
            t[i + Count] = carry;
        }
        for (int i = 0; i < Count; i++)
        {
            ulong factor = t[i] * negativeInverse;
            ulong carry = 0;
            for (int j = 0; j < Count; j++)
            {
                UInt128 value = (UInt128)factor * Prime[j] + t[i + j] + carry;
                t[i + j] = (ulong)value;
                carry = (ulong)(value >> 64);
            }
            for (int k = i + Count; k <= 2 * Count; k++)
            {
                UInt128 value = (UInt128)t[k] + carry;
                t[k] = (ulong)value;
                carry = (ulong)(value >> 64);
            }
        }
        Number candidate = default;
        for (int i = 0; i < Count; i++) candidate[i] = t[i + Count];
        Number reduced = SubtractRaw(candidate, Prime, out ulong borrow);
        Number result = Choose(candidate, reduced, t[2 * Count] | (borrow ^ 1));
        CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(t));
        return result;
    }

    internal Number Invert(Number a) => Pow(a, MinusSmall(Prime, 2));
    internal Number Sqrt(Number a)
    {
        Number exponent = default;
        for (int i = 0; i < Count; i++)
            exponent[i] = (Prime[i] >> 2) | (i + 1 < Count ? Prime[i + 1] << 62 : 0);
        // All supported primes are 3 modulo 4, so (p + 1)/4 = (p >> 2) + 1.
        ulong carry = 1;
        for (int i = 0; i < Count; i++)
        {
            UInt128 sum = (UInt128)exponent[i] + carry;
            exponent[i] = (ulong)sum;
            carry = (ulong)(sum >> 64);
        }
        return Pow(a, exponent);
    }

    internal Number Pow(Number a, Number exponent)
    {
        Number result = One;
        for (int i = Count * 64 - 1; i >= 0; i--)
        {
            result = Multiply(result, result);
            if (((exponent[i / 64] >> (i % 64)) & 1) != 0) result = Multiply(result, a);
        }
        return result;
    }

    internal static Number MinusSmall(Number value, ulong small)
    {
        ulong borrow = small;
        for (int i = 0; i < 7; i++)
        {
            UInt128 difference = (UInt128)value[i] - borrow;
            value[i] = (ulong)difference;
            borrow = (ulong)(difference >> 127);
        }
        return value;
    }

    internal Number Choose(Number a, Number b, ulong bit)
    {
        ulong mask = 0UL - bit;
        Number result = default;
        for (int i = 0; i < Count; i++) result[i] = a[i] ^ ((a[i] ^ b[i]) & mask);
        return result;
    }

    internal ulong EqualBit(Number a, Number b)
    {
        ulong difference = 0;
        for (int i = 0; i < Count; i++) difference |= a[i] ^ b[i];
        return ZeroBit(difference);
    }

    private static ulong ZeroBit(ulong x) => 1 ^ ((x | (0UL - x)) >> 63);
}
