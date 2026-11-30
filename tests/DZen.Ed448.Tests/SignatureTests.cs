using System.Text.Json;
using SignatureAlgorithm = DZen.Ed448.Ed448;

namespace DZen.Ed448.Tests;

public class SignatureTests
{
    public record Vector(string Name, string SecretKey, string PublicKey, string Message, string Context, string Signature, bool Prehash);
    public static IEnumerable<object[]> Vectors()
    {
        var vectors = JsonSerializer.Deserialize<Vector[]>(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Vectors", "rfc8032.json")))!;
        return vectors.Select(vector => new object[] { vector });
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void EveryRfc8032Ed448AndEd448phVector(Vector vector)
    {
        byte[] key = Convert.FromHexString(vector.SecretKey), pk = Convert.FromHexString(vector.PublicKey);
        byte[] message = Convert.FromHexString(vector.Message), context = Convert.FromHexString(vector.Context);
        byte[] signature = Convert.FromHexString(vector.Signature);
        Assert.Equal(pk, SignatureAlgorithm.GetPublicKey(key));
        byte[] actual = vector.Prehash ? SignatureAlgorithm.SignPh(key, message, context) : SignatureAlgorithm.Sign(key, message, context);
        Assert.Equal(signature, actual);
        Assert.True(vector.Prehash ? SignatureAlgorithm.VerifyPh(pk, message, actual, context) : SignatureAlgorithm.Verify(pk, message, actual, context));
        actual[0] ^= 1;
        Assert.False(vector.Prehash ? SignatureAlgorithm.VerifyPh(pk, message, actual, context) : SignatureAlgorithm.Verify(pk, message, actual, context));
        Assert.False(vector.Prehash ? SignatureAlgorithm.VerifyPh(pk, message, signature, "wrong"u8) : SignatureAlgorithm.Verify(pk, message, signature, "wrong"u8));
    }

    [Fact]
    public void RejectsMalformedInputsAndSeparatesModes()
    {
        byte[] key = Enumerable.Range(0, 57).Select(i => (byte)i).ToArray();
        byte[] pk = SignatureAlgorithm.GetPublicKey(key);
        byte[] signature = SignatureAlgorithm.Sign(key, "test"u8);
        Assert.False(SignatureAlgorithm.VerifyPh(pk, "test"u8, signature));
        Assert.False(SignatureAlgorithm.Verify(pk, "other"u8, signature));
        Assert.False(SignatureAlgorithm.Verify(pk, "test"u8, signature[..113]));
        Assert.False(SignatureAlgorithm.Verify(pk[..56], "test"u8, signature));
        Assert.False(SignatureAlgorithm.VerifyPh(pk[..56], "test"u8, signature, "context"u8));
        signature[113] = 1;
        Assert.False(SignatureAlgorithm.Verify(pk, "test"u8, signature));
        Assert.Throws<ArgumentException>(() => SignatureAlgorithm.Sign(new byte[56], []));
        Assert.Throws<ArgumentException>(() => SignatureAlgorithm.SignPh(new byte[56], []));
        Assert.Throws<ArgumentException>(() => SignatureAlgorithm.GetPublicKey(new byte[56]));
        Assert.Throws<ArgumentException>(() => SignatureAlgorithm.Sign(key, [], new byte[256]));
        Assert.Throws<ArgumentException>(() => SignatureAlgorithm.Verify(pk, [], signature, new byte[256]));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task SigningUsesOneSnapshotWhenInputsChange(bool prehash, bool changeContext)
    {
        byte[] key = Enumerable.Range(0, 57).Select(i => (byte)i).ToArray();
        byte[] message = [0];
        byte[] context = [0];
        byte[] changing = changeContext ? context : message;
        byte[] Sign() => prehash
            ? SignatureAlgorithm.SignPh(key, message, context)
            : SignatureAlgorithm.Sign(key, message, context);

        byte[] first = Sign();
        changing[0] = 1;
        byte[] second = Sign();
        using var stop = new CancellationTokenSource();
        using var started = new ManualResetEventSlim();
        Task writer = Task.Run(() =>
        {
            started.Set();
            while (!stop.IsCancellationRequested)
            {
                Volatile.Write(ref changing[0], (byte)0);
                Thread.Yield();
                Volatile.Write(ref changing[0], (byte)1);
                Thread.Yield();
            }
        });
        try
        {
            started.Wait();
            for (int i = 0; i < 8; i++)
            {
                byte[] actual = Sign();
                Assert.True(actual.SequenceEqual(first) || actual.SequenceEqual(second),
                    "Signature did not match either consistent input.");
            }
        }
        finally
        {
            stop.Cancel();
            await writer;
        }
    }
}
