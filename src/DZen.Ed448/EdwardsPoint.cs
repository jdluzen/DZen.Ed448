using System.Security.Cryptography;

namespace DZen.Ed448;

/// <summary>An edwards448 point (RFC 8032 section 5.2). Default is invalid, not the identity.</summary>
public readonly struct EdwardsPoint : IEquatable<EdwardsPoint>
{
    public const int ByteLength = 57;
    private readonly FieldElement x, y, z;
    private readonly bool initialized;
    private EdwardsPoint(FieldElement x, FieldElement y, FieldElement z)
    {
        this.x = x; this.y = y; this.z = z; initialized = true;
    }
    public static EdwardsPoint Identity => new(FieldElement.Zero, FieldElement.One, FieldElement.One);
    private static readonly EdwardsPoint generator = CreateGenerator();
    public static EdwardsPoint Basepoint => generator;
    private static EdwardsPoint CreateGenerator()
    {
        byte[] bytes = Convert.FromHexString("14FA30F25B790898ADC8D74E2C13BDFDC4397CE61CFFD33AD7C2A0051E9C78874098A36C7373EA4B62C7C9563720768824BCB66E71463F6900");
        if (!TryFromBytes(bytes, out var point)) throw new InvalidOperationException("Invalid edwards448 basepoint.");
        return point;
    }
    private void Validate()
    {
        if (!initialized) throw new InvalidOperationException("default(EdwardsPoint) is invalid.");
    }
    public bool IsIdentity { get { Validate(); return (x.ZeroBit & y.EqualsBit(z)) == 1; } }
    /// <summary>Tests prime-order subgroup membership; includes the identity. Variable time, for public points.</summary>
    public bool IsTorsionFree => (Multiply(Scalar.MinusOne) + this).IsIdentity;

    public static bool TryFromBytes(ReadOnlySpan<byte> bytes, out EdwardsPoint point)
    {
        point = default;
        if (bytes.Length != ByteLength || (bytes[56] & 0x7f) != 0 ||
            !FieldElement.TryFromCanonicalBytes(bytes[..56], out var y)) return false;
        FieldElement yy = y.Square();
        FieldElement ratio = (yy - FieldElement.One) * (FieldElement.D * yy - FieldElement.One).Invert();
        if (!ratio.TrySqrt(out var x)) return false;
        ulong sign = (ulong)(bytes[56] >> 7);
        if (x.IsZero && sign != 0) return false;
        x = FieldElement.Select(x, -x, x.Parity ^ sign);
        point = new(x, y, FieldElement.One);
        return true;
    }

    public void WriteBytes(Span<byte> destination)
    {
        Validate();
        if (destination.Length < ByteLength) throw new ArgumentException("Destination too short.", nameof(destination));
        FieldElement inverse = z.Invert();
        (y * inverse).WriteBytes(destination);
        destination[56] = (byte)((x * inverse).Parity << 7);
    }
    public byte[] ToBytes() { byte[] bytes = new byte[ByteLength]; WriteBytes(bytes); return bytes; }

    public static EdwardsPoint Add(EdwardsPoint p, EdwardsPoint q)
    {
        p.Validate(); q.Validate();
        FieldElement a = p.z * q.z, b = a.Square(), c = p.x * q.x, d = p.y * q.y;
        FieldElement e = FieldElement.D * c * d, f = b - e, g = b + e;
        FieldElement h = (p.x + p.y) * (q.x + q.y);
        return new(a * f * (h - c - d), a * g * (d - c), f * g);
    }
    public EdwardsPoint Double()
    {
        Validate();
        FieldElement b = (x + y).Square(), c = x.Square(), d = y.Square(), e = c + d;
        FieldElement h = z.Square(), j = e - h - h;
        return new((b - e) * j, e * (c - d), e * j);
    }
    public EdwardsPoint Negate() { Validate(); return new(-x, y, z); }
    private static EdwardsPoint Select(EdwardsPoint a, EdwardsPoint b, ulong bit) =>
        new(FieldElement.Select(a.x, b.x, bit), FieldElement.Select(a.y, b.y, bit), FieldElement.Select(a.z, b.z, bit));
    public EdwardsPoint Multiply(Scalar scalar)
    {
        Validate();
        Span<byte> bytes = stackalloc byte[Scalar.ByteLength];
        scalar.WriteBytes(bytes);
        try
        {
            EdwardsPoint result = Identity;
            for (int i = 445; i >= 0; i--)
            {
                result = result.Double();
                result = Select(result, Add(result, this), (ulong)((bytes[i / 8] >> (i % 8)) & 1));
            }
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    public static EdwardsPoint MultiplyBase(Scalar scalar) => Basepoint.Multiply(scalar);
    public static EdwardsPoint operator +(EdwardsPoint a, EdwardsPoint b) => Add(a, b);
    public static EdwardsPoint operator -(EdwardsPoint a, EdwardsPoint b) => Add(a, b.Negate());
    public static EdwardsPoint operator -(EdwardsPoint a) => a.Negate();
    public bool Equals(EdwardsPoint other)
    {
        Validate(); other.Validate();
        return ((x * other.z).EqualsBit(other.x * z) & (y * other.z).EqualsBit(other.y * z)) == 1;
    }
    public override bool Equals(object? obj) => obj is EdwardsPoint other && Equals(other);
    public static bool operator ==(EdwardsPoint a, EdwardsPoint b) => a.Equals(b);
    public static bool operator !=(EdwardsPoint a, EdwardsPoint b) => !a.Equals(b);
    public override int GetHashCode() => throw new NotSupportedException("Points must not be used as hash keys.");
    public override string ToString() => nameof(EdwardsPoint);
}
