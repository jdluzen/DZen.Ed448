using System.Security.Cryptography;
using DZen.Ed448.Internal;

namespace DZen.Ed448;

/// <summary>A canonical integer modulo the edwards448 subgroup order. Default is zero.</summary>
public readonly struct Scalar : IEquatable<Scalar>
{
    public const int ByteLength = 57;
    public const int WideByteLength = 114;
    private static readonly Modulus Mod = new("3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7CCA23E9C44EDB49AED63690216CC2728DC58F552378C292AB5844F3");
    private readonly Number value;
    private Scalar(Number value) => this.value = value;
    public static Scalar Zero => default;
    public static Scalar One => new(Mod.One);
    public static Scalar MinusOne => Zero - One;
    public bool IsZero => Mod.EqualBit(value, default) == 1;
    public static Scalar FromUInt64(ulong value) => new(Mod.FromUInt64(value));

    public static bool TryFromCanonicalBytes(ReadOnlySpan<byte> bytes, out Scalar result)
    {
        result = default;
        if (bytes.Length != ByteLength) return false;
        bool valid = Mod.TryRead(bytes, true, out Number parsed);
        result = new(parsed);
        return valid;
    }

    /// <summary>Reduces exactly 114 little-endian bytes. No clamping is performed.</summary>
    public static Scalar FromWideBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != WideByteLength) throw new ArgumentException("Expected 114 bytes.", nameof(bytes));
        return new(Mod.Reduce(bytes, true));
    }

    public static Scalar FromBytesModOrder(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ByteLength) throw new ArgumentException("Expected 57 bytes.", nameof(bytes));
        return new(Mod.Reduce(bytes, true));
    }

    public static Scalar Random()
    {
        Span<byte> bytes = stackalloc byte[ByteLength];
        try
        {
            Scalar result;
            do
            {
                RandomNumberGenerator.Fill(bytes);
                bytes[56] = 0;
                bytes[55] &= 0x3f;
            } while (!TryFromCanonicalBytes(bytes, out result));
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public void WriteBytes(Span<byte> destination)
    {
        if (destination.Length < ByteLength) throw new ArgumentException("Destination too short.", nameof(destination));
        Mod.Write(value, destination[..ByteLength], true);
    }

    public byte[] ToBytes() { byte[] bytes = new byte[ByteLength]; WriteBytes(bytes); return bytes; }
    public Scalar Invert()
    {
        if (IsZero) throw new DivideByZeroException("Zero has no inverse.");
        return new(Mod.Invert(value));
    }
    public Scalar Negate() => Zero - this;
    public static Scalar operator +(Scalar a, Scalar b) => new(Mod.Add(a.value, b.value));
    public static Scalar operator -(Scalar a, Scalar b) => new(Mod.Subtract(a.value, b.value));
    public static Scalar operator -(Scalar a) => a.Negate();
    public static Scalar operator *(Scalar a, Scalar b) => new(Mod.Multiply(a.value, b.value));
    public bool Equals(Scalar other) => Mod.EqualBit(value, other.value) == 1;
    public override bool Equals(object? obj) => obj is Scalar other && Equals(other);
    public static bool operator ==(Scalar a, Scalar b) => a.Equals(b);
    public static bool operator !=(Scalar a, Scalar b) => !a.Equals(b);
    public override int GetHashCode() => throw new NotSupportedException("Scalars must not be used as hash keys.");
    public override string ToString() => nameof(Scalar);
}
