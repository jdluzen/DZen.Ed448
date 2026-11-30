using DZen.Ed448.Internal;

namespace DZen.Ed448;

/// <summary>An element of GF(2^448 - 2^224 - 1). Default is zero.</summary>
public readonly struct FieldElement : IEquatable<FieldElement>
{
    public const int ByteLength = 56;
    private static readonly Modulus Mod = new("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
    private readonly Number value;
    private FieldElement(Number value) => this.value = value;
    public static FieldElement Zero => default;
    public static FieldElement One => new(Mod.One);
    public static FieldElement D => -FromUInt64(39081);
    public bool IsZero => ZeroBit == 1;
    internal ulong ZeroBit => Mod.EqualBit(value, default);
    public static FieldElement FromUInt64(ulong value) => new(Mod.FromUInt64(value));
    public static bool TryFromCanonicalBytes(ReadOnlySpan<byte> bytes, out FieldElement result)
    {
        result = default;
        if (bytes.Length != ByteLength) return false;
        bool valid = Mod.TryRead(bytes, true, out var parsed);
        result = new(parsed);
        return valid;
    }
    public void WriteBytes(Span<byte> destination)
    {
        if (destination.Length < ByteLength) throw new ArgumentException("Destination too short.", nameof(destination));
        Mod.Write(value, destination[..ByteLength], true);
    }
    public byte[] ToBytes() { byte[] bytes = new byte[ByteLength]; WriteBytes(bytes); return bytes; }
    internal ulong Parity
    {
        get { Span<byte> bytes = stackalloc byte[ByteLength]; WriteBytes(bytes); return (ulong)(bytes[0] & 1); }
    }
    public FieldElement Invert()
    {
        if (IsZero) throw new DivideByZeroException("Zero has no inverse.");
        return new(Mod.Invert(value));
    }
    public FieldElement Square() => this * this;
    public bool TrySqrt(out FieldElement root)
    {
        FieldElement candidate = new(Mod.Sqrt(value));
        ulong valid = Mod.EqualBit((candidate * candidate).value, value);
        root = Select(Zero, candidate, valid);
        return valid == 1;
    }
    internal static FieldElement Select(FieldElement a, FieldElement b, ulong bit) => new(Mod.Choose(a.value, b.value, bit));
    internal ulong EqualsBit(FieldElement b) => Mod.EqualBit(value, b.value);
    public static FieldElement operator +(FieldElement a, FieldElement b) => new(Mod.Add(a.value, b.value));
    public static FieldElement operator -(FieldElement a, FieldElement b) => new(Mod.Subtract(a.value, b.value));
    public static FieldElement operator -(FieldElement a) => Zero - a;
    public static FieldElement operator *(FieldElement a, FieldElement b) => new(Mod.Multiply(a.value, b.value));
    public bool Equals(FieldElement other) => EqualsBit(other) == 1;
    public override bool Equals(object? obj) => obj is FieldElement other && Equals(other);
    public static bool operator ==(FieldElement a, FieldElement b) => a.Equals(b);
    public static bool operator !=(FieldElement a, FieldElement b) => !a.Equals(b);
    public override int GetHashCode() => throw new NotSupportedException("Field elements must not be used as hash keys.");
    public override string ToString() => nameof(FieldElement);
}
