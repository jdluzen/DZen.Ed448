using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SignatureAlgorithm = DZen.Ed448.Ed448;

namespace DZen.Ed448.InteropTests;

public class RustInteropTests
{
    [Fact]
    public async Task Ed448AndEd448phInteroperateWithRust()
    {
        string executable = Environment.GetEnvironmentVariable("ED448_INTEROP_REFERENCE")
            ?? throw new InvalidOperationException("Set ED448_INTEROP_REFERENCE to the built Rust reference executable.");
        using var process = Process.Start(new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        }) ?? throw new InvalidOperationException("Could not start Rust reference.");
        Task<string> stderr = process.StandardError.ReadToEndAsync();

        JsonElement Call(object request)
        {
            process.StandardInput.WriteLine(JsonSerializer.Serialize(request));
            process.StandardInput.Flush();
            string? line = process.StandardOutput.ReadLine();
            if (line is null)
                throw new InvalidOperationException($"Rust reference exited: {stderr.GetAwaiter().GetResult()}");
            using var document = JsonDocument.Parse(line);
            return document.RootElement.Clone();
        }

        static string Hex(byte[] value) => Convert.ToHexString(value);
        static byte[] Parse(JsonElement value, string name) => Convert.FromHexString(value.GetProperty(name).GetString()!);
        static byte[] Generate(string label, int index, int length) =>
            Shake256.HashData(Encoding.UTF8.GetBytes($"dotnet-ed448-interop-v1:{label}:{index}"), length);

        bool RustVerify(byte[] pk, byte[] message, byte[] signature, byte[] context, bool prehash) =>
            Call(new { operation = "verify", publicKey = Hex(pk), message = Hex(message), signature = Hex(signature), context = Hex(context), prehash })
                .GetProperty("valid").GetBoolean();

        static bool DotnetVerify(byte[] pk, byte[] message, byte[] signature, byte[] context, bool prehash) =>
            prehash ? SignatureAlgorithm.VerifyPh(pk, message, signature, context)
                    : SignatureAlgorithm.Verify(pk, message, signature, context);

        int[] messageLengths = [0, 1, 128, 1025];
        int[] contextLengths = [0, 1, 17, 255];
        for (int i = 0; i < messageLengths.Length; i++)
        {
            JsonElement generated = Call(new { operation = "generate", index = i });
            for (int origin = 0; origin < 2; origin++)
            {
                byte[] seed = origin == 0 ? Parse(generated, "seed") : Generate("seed", i, 57);
                byte[] message = origin == 0 ? Parse(generated, "message") : Generate("message", i, messageLengths[i]);
                byte[] context = origin == 0 ? Parse(generated, "context") : Generate("context", i, contextLengths[i]);
                byte[] dotnetKey = SignatureAlgorithm.GetPublicKey(seed);
                foreach (bool prehash in new[] { false, true })
                {
                    JsonElement signed = Call(new { operation = "sign", seed = Hex(seed), message = Hex(message), context = Hex(context), prehash });
                    byte[] rustKey = Parse(signed, "publicKey");
                    byte[] rustSignature = Parse(signed, "signature");
                    byte[] dotnetSignature = prehash ? SignatureAlgorithm.SignPh(seed, message, context) : SignatureAlgorithm.Sign(seed, message, context);
                    Assert.Equal(dotnetKey, rustKey);
                    Assert.Equal(dotnetSignature, rustSignature);
                    Assert.True(DotnetVerify(rustKey, message, rustSignature, context, prehash));
                    Assert.True(RustVerify(dotnetKey, message, dotnetSignature, context, prehash));

                    byte[] wrongMessage = message.Length == 0 ? [1] : (byte[])message.Clone();
                    wrongMessage[0] ^= 0x80;
                    byte[] wrongContext = context.Length == 0 ? [1] : (byte[])context.Clone();
                    wrongContext[0] ^= 0x80;
                    byte[] wrongSignature = (byte[])dotnetSignature.Clone();
                    wrongSignature[0] ^= 1;
                    byte[] nonCanonicalS = (byte[])dotnetSignature.Clone();
                    nonCanonicalS[113] = 1;
                    byte[] invalidR = (byte[])dotnetSignature.Clone();
                    Array.Fill(invalidR, (byte)0xff, 0, 57);
                    byte[] invalidKey = new byte[57];
                    Array.Fill(invalidKey, (byte)0xff);
                    byte[] wrongKey = SignatureAlgorithm.GetPublicKey(Generate("wrong-key", i, 57));

                    foreach ((byte[] pk, byte[] msg, byte[] sig, byte[] ctx, bool mode) in new[]
                    {
                        (dotnetKey, wrongMessage, dotnetSignature, context, prehash),
                        (dotnetKey, message, dotnetSignature, wrongContext, prehash),
                        (dotnetKey, message, dotnetSignature, context, !prehash),
                        (dotnetKey, message, wrongSignature, context, prehash),
                        (dotnetKey, message, nonCanonicalS, context, prehash),
                        (dotnetKey, message, invalidR, context, prehash),
                        (dotnetKey, message, dotnetSignature[..113], context, prehash),
                        (dotnetKey[..56], message, dotnetSignature, context, prehash),
                        (invalidKey, message, dotnetSignature, context, prehash),
                        (wrongKey, message, dotnetSignature, context, prehash),
                    })
                    {
                        Assert.False(DotnetVerify(pk, msg, sig, ctx, mode));
                        Assert.False(RustVerify(pk, msg, sig, ctx, mode));
                    }
                }
            }
        }
        process.StandardInput.Close();
        Assert.True(process.WaitForExit(10000), "Rust reference did not exit.");
        Assert.True(process.ExitCode == 0, await stderr);
    }
}
