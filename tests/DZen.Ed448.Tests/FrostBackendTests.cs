namespace DZen.Ed448.Tests;

public class FrostBackendTests
{
    [Fact]
    public void Rfc9591AppendixE2GroupAndSignatureVector()
    {
        byte[] secret = Convert.FromHexString("6298e1eef3c379392caaed061ed8a31033c9e9e3420726f23b404158a401cd9df24632adfe6b418dc942d8a091817dd8bd70e1c72ba52f3c00");
        byte[] pk = Convert.FromHexString("3832f82fda00ff5365b0376df705675b63d2a93c24c6e81d40801ba265632be10f443f95968fadb70d10786827f30dc001c8d0f9b7c1d1b000");
        Assert.True(Scalar.TryFromCanonicalBytes(secret, out var s));
        Assert.Equal(pk, EdwardsPoint.MultiplyBase(s).ToBytes());
        Assert.True(EdwardsPoint.TryFromBytes(pk, out var point));
        Assert.True(point.IsTorsionFree);
        Assert.False(point.IsIdentity);
        byte[] signature = Convert.FromHexString(
            "cd642cba59c449dad8e896a78a60e8edfcbd9040df524370891ff8077d47ce72" +
            "1d683874483795f0d85efcbd642c4510614328605a19c6ed806ffb773b6956419537c" +
            "dfdb2b2a51948733de192dcc4b82dc31580a536db6d435e0cb3ce322fbcf9ec23362d" +
            "da27092c08767e607bf2093600");
        Assert.True(Ed448.Verify(pk, "test"u8, signature));
    }
}
