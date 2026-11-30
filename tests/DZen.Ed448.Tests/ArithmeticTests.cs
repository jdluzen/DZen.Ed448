using System.Numerics;
using System.Security.Cryptography;

namespace DZen.Ed448.Tests;

public class ArithmeticTests
{
    private static readonly BigInteger P = (BigInteger.One << 448) - (BigInteger.One << 224) - 1;
    private static readonly BigInteger L = (BigInteger.One << 446) - BigInteger.Parse("13818066809895115352007386748515426880336692474882178609894547503885");
    private static BigInteger Integer(byte[] bytes) => new(bytes, true, false);
    private static byte[] Bytes(BigInteger n, int length)
    {
        byte[] result = new byte[length];
        Assert.True(n.TryWriteBytes(result, out _, true, false));
        return result;
    }
    private static FieldElement Field(BigInteger x)
    {
        Assert.True(FieldElement.TryFromCanonicalBytes(Bytes(x, 56), out var value));
        return value;
    }
    private static Scalar Sc(BigInteger x)
    {
        Assert.True(Scalar.TryFromCanonicalBytes(Bytes(x, 57), out var value));
        return value;
    }

    [Fact]
    public void FieldAndScalarArithmeticMatchesIndependentIntegerOracle()
    {
        BigInteger[] edges = [0, 1, 2, ulong.MaxValue, P - 2, P - 1];
        foreach (BigInteger a in edges)
        foreach (BigInteger b in edges)
        {
            Assert.Equal((a + b) % P, Integer((Field(a) + Field(b)).ToBytes()));
            Assert.Equal((a - b + P) % P, Integer((Field(a) - Field(b)).ToBytes()));
            Assert.Equal(a * b % P, Integer((Field(a) * Field(b)).ToBytes()));
        }
        var rng = new Random(8032);
        for (int i = 0; i < 80; i++)
        {
            byte[] buffer = new byte[114];
            rng.NextBytes(buffer);
            BigInteger a = Integer(buffer) % P;
            rng.NextBytes(buffer);
            BigInteger b = Integer(buffer) % P;
            Assert.Equal(a * b % P, Integer((Field(a) * Field(b)).ToBytes()));
            Assert.Equal((a + b) % P, Integer((Field(a) + Field(b)).ToBytes()));
            Assert.Equal((a - b + P) % P, Integer((Field(a) - Field(b)).ToBytes()));
            BigInteger s = a % L, t = b % L;
            Assert.Equal(s * t % L, Integer((Sc(s) * Sc(t)).ToBytes()));
            Assert.Equal((s + t) % L, Integer((Sc(s) + Sc(t)).ToBytes()));
            Assert.Equal((s - t + L) % L, Integer((Sc(s) - Sc(t)).ToBytes()));
            Assert.Equal(Integer(buffer) % L, Integer(Scalar.FromWideBytes(buffer).ToBytes()));
            if (i < 6)
            {
                Assert.Equal(FieldElement.One, Field(a) * Field(a).Invert());
                Assert.Equal(Scalar.One, Sc(s) * Sc(s).Invert());
                Assert.True(Field(a).Square().TrySqrt(out var root));
                Assert.Equal(Field(a).Square(), root.Square());
            }
        }
    }

    [Fact]
    public void CanonicalBoundariesAndOutputContracts()
    {
        Assert.False(FieldElement.TryFromCanonicalBytes(Bytes(P, 56), out var field));
        Assert.Equal(FieldElement.Zero, field);
        Assert.False(Scalar.TryFromCanonicalBytes(Bytes(L, 57), out var scalar));
        Assert.Equal(Scalar.Zero, scalar);
        Assert.False(Scalar.TryFromCanonicalBytes(Bytes(BigInteger.One << 448, 57), out _));
        Assert.False(Scalar.TryFromCanonicalBytes(new byte[56], out _));
        Assert.False(FieldElement.TryFromCanonicalBytes(new byte[55], out _));
        Assert.Throws<DivideByZeroException>(() => Scalar.Zero.Invert());
        Assert.Throws<DivideByZeroException>(() => FieldElement.Zero.Invert());
        Assert.Throws<ArgumentException>(() => Scalar.FromWideBytes(new byte[113]));
        byte[] destination = Enumerable.Repeat((byte)0xa5, 58).ToArray();
        Scalar.One.WriteBytes(destination);
        Assert.Equal(0xa5, destination[57]);
        Assert.Equal(BigInteger.One, Integer(destination[..57]));
        Assert.Throws<ArgumentException>(() => Scalar.One.WriteBytes(new byte[56]));
    }

    [Fact]
    public void GroupLawsAndStrictDecoding()
    {
        var g = EdwardsPoint.Basepoint;
        Assert.True(g.IsTorsionFree);
        Assert.False(g.IsIdentity);
        Assert.True(EdwardsPoint.Identity.IsTorsionFree);
        Assert.Equal(g, g + EdwardsPoint.Identity);
        Assert.Equal(EdwardsPoint.Identity, g + -g);
        Assert.Equal(g.Double(), g + g);
        Assert.Equal(g.Multiply(Scalar.FromUInt64(15)),
            g.Multiply(Scalar.FromUInt64(7)) + g.Multiply(Scalar.FromUInt64(8)));
        Assert.Equal(EdwardsPoint.Identity, g.Multiply(Scalar.Zero));
        Assert.True((g.Multiply(Scalar.MinusOne) + g).IsIdentity);
        Assert.True(EdwardsPoint.TryFromBytes(g.ToBytes(), out var decoded));
        Assert.Equal(g, decoded);
        byte[] torsion = Bytes(P - 1, 57);
        Assert.True(EdwardsPoint.TryFromBytes(torsion, out var t));
        Assert.False(t.IsTorsionFree);
        byte[] invalid = Bytes(P, 57);
        Assert.False(EdwardsPoint.TryFromBytes(invalid, out _));
        invalid = EdwardsPoint.Identity.ToBytes();
        invalid[56] = 128;
        Assert.False(EdwardsPoint.TryFromBytes(invalid, out _));
        invalid = g.ToBytes();
        invalid[56] |= 1;
        Assert.False(EdwardsPoint.TryFromBytes(invalid, out _));
        Assert.Throws<InvalidOperationException>(() => default(EdwardsPoint).ToBytes());
        Assert.Throws<InvalidOperationException>(() => default(EdwardsPoint) + g);
    }
}
