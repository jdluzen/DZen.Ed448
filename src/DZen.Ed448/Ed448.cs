using System.Security.Cryptography;

namespace DZen.Ed448;

/// <summary>Ed448 and Ed448ph signatures, RFC 8032 sections 5.2, 7.4 and 7.5.</summary>
public static class Ed448
{
    public const int PrivateKeySize = 57;
    public const int PublicKeySize = 57;
    public const int SignatureSize = 114;

    public static byte[] GeneratePrivateKey() => RandomNumberGenerator.GetBytes(PrivateKeySize);

    private static void CheckContext(ReadOnlySpan<byte> context)
    {
        if (context.Length > 255) throw new ArgumentException("Context must be at most 255 bytes.", nameof(context));
    }

    private static Scalar Expand(ReadOnlySpan<byte> key, Span<byte> expanded)
    {
        if (key.Length != PrivateKeySize) throw new ArgumentException("Expected a 57-byte private seed.", nameof(key));
        Shake256.HashData(key, expanded);
        expanded[0] &= 252;
        expanded[55] |= 128;
        expanded[56] = 0;
        return Scalar.FromBytesModOrder(expanded[..57]);
    }

    private static void AppendDomain(Shake256 hash, bool prehash, ReadOnlySpan<byte> context)
    {
        Span<byte> domain = stackalloc byte[10];
        "SigEd448"u8.CopyTo(domain);
        domain[8] = prehash ? (byte)1 : (byte)0;
        domain[9] = (byte)context.Length;
        hash.AppendData(domain);
        hash.AppendData(context);
    }

    public static byte[] GetPublicKey(ReadOnlySpan<byte> privateKey)
    {
        Span<byte> expanded = stackalloc byte[114];
        try { return EdwardsPoint.MultiplyBase(Expand(privateKey, expanded)).ToBytes(); }
        finally { CryptographicOperations.ZeroMemory(expanded); }
    }

    public static byte[] Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default) =>
        SignCore(privateKey, message, context, false);

    /// <summary>Hashes the supplied message with SHAKE256 to 64 bytes, then signs in Ed448ph mode.</summary>
    public static byte[] SignPh(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default) =>
        SignCore(privateKey, message, context, true);

    private static byte[] SignCore(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, bool prehash)
    {
        CheckContext(context);
        Span<byte> expanded = stackalloc byte[114];
        Span<byte> digest = stackalloc byte[114];
        Span<byte> prehashed = stackalloc byte[64];
        Span<byte> contextSnapshot = stackalloc byte[context.Length];
        byte[]? messageSnapshot = null;
        try
        {
            Scalar s = Expand(key, expanded);
            byte[] pk = EdwardsPoint.MultiplyBase(s).ToBytes();
            context.CopyTo(contextSnapshot);
            scoped ReadOnlySpan<byte> signingMessage;
            if (prehash)
            {
                Shake256.HashData(message, prehashed);
                signingMessage = prehashed;
            }
            else
            {
                messageSnapshot = message.ToArray();
                signingMessage = messageSnapshot;
            }
            using var hash = new Shake256();
            AppendDomain(hash, prehash, contextSnapshot);
            hash.AppendData(expanded[57..]);
            hash.AppendData(signingMessage);
            hash.GetHashAndReset(digest);
            Scalar r = Scalar.FromWideBytes(digest);
            byte[] signature = new byte[SignatureSize];
            EdwardsPoint.MultiplyBase(r).WriteBytes(signature);
            AppendDomain(hash, prehash, contextSnapshot);
            hash.AppendData(signature.AsSpan(0, 57));
            hash.AppendData(pk);
            hash.AppendData(signingMessage);
            hash.GetHashAndReset(digest);
            Scalar k = Scalar.FromWideBytes(digest);
            (r + k * s).WriteBytes(signature.AsSpan(57));
            return signature;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expanded);
            CryptographicOperations.ZeroMemory(digest);
            CryptographicOperations.ZeroMemory(prehashed);
            CryptographicOperations.ZeroMemory(contextSnapshot);
            if (messageSnapshot is not null) CryptographicOperations.ZeroMemory(messageSnapshot);
        }
    }

    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default) =>
        VerifyCore(publicKey, message, signature, context, false);

    public static bool VerifyPh(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default) =>
        VerifyCore(publicKey, message, signature, context, true);

    private static bool VerifyCore(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context, bool prehash)
    {
        CheckContext(context);
        if (signature.Length != SignatureSize || !EdwardsPoint.TryFromBytes(publicKey, out var a) ||
            !EdwardsPoint.TryFromBytes(signature[..57], out var r) ||
            !Scalar.TryFromCanonicalBytes(signature[57..], out var s)) return false;
        Span<byte> digest = stackalloc byte[114];
        Span<byte> prehashed = stackalloc byte[64];
        try
        {
            if (prehash) Shake256.HashData(message, prehashed);
            using var hash = new Shake256();
            AppendDomain(hash, prehash, context);
            hash.AppendData(signature[..57]);
            hash.AppendData(publicKey);
            hash.AppendData(prehash ? prehashed : message);
            hash.GetHashAndReset(digest);
            Scalar k = Scalar.FromWideBytes(digest);
            return EdwardsPoint.MultiplyBase(s).Double().Double() == (r + a.Multiply(k)).Double().Double();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(digest);
            CryptographicOperations.ZeroMemory(prehashed);
        }
    }
}
