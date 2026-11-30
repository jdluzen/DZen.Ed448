# DZen.Ed448

A pure managed C# implementation of **edwards448** group and scalar arithmetic,
plus **Ed448 and Ed448ph** signatures from RFC 8032. The group API is suitable
for layering protocols such as RFC 9591 FROST on top without treating an EdDSA
seed as a FROST scalar.

[![NuGet](https://img.shields.io/nuget/v/DZen.Ed448)](https://www.nuget.org/packages/DZen.Ed448)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE.txt)
[![.NET 8](https://img.shields.io/badge/.NET-8.0-blue)](https://dotnet.microsoft.com)

---

## What it does

- Fixed-width field arithmetic modulo `2^448 - 2^224 - 1`.
- Canonical 57-byte little-endian subgroup scalars, arithmetic, inversion,
  CSPRNG sampling, and 57-/114-byte modular reduction.
- Edwards point addition, subtraction, doubling, negation, multiplication,
  canonical 57-byte encoding, strict decoding, and subgroup checking.
- RFC 8032 Ed448/Ed448ph key derivation, signing, verification, and contexts.
- All 11 published Ed448/Ed448ph vectors in RFC 8032 sections 7.4 and 7.5,
  plus the RFC 9591 Appendix E.2 public-key and aggregate-signature vector.

This is not X448, decaf448, FROST, or a distributed key generation protocol.
No native libraries, external runtime packages, or `BigInteger` secret arithmetic
are used. SHAKE256 uses the .NET cryptography API and requires platform support
(`System.Security.Cryptography.Shake256.IsSupported`).

---

## Hardware acceleration

The field, scalar, and point implementations are **scalar only**. They use
64-bit limbs with `UInt128` intermediates and Montgomery reduction. Point
multiplication has a fixed 446-bit double-and-add schedule with masked
selection. There are no SIMD intrinsics, secret-indexed tables, or vectorized
dispatch paths. SHAKE256 may use platform acceleration independently.

---

## Installation

The package ID is `DZen.Ed448`; the prepared version is `0.1.0-preview.2`.
Package preparation does not imply publication to NuGet.org.
Do not use `0.1.0-preview.1`; packages with that version may contain the older
signer that rereads mutable inputs.

```powershell
dotnet add package DZen.Ed448 --version 0.1.0-preview.2
```

The library targets **.NET 8.0** and is consumable from newer .NET targets.
It has no third-party runtime dependencies. For adjacent source development,
consumers can reference `src\DZen.Ed448\DZen.Ed448.csproj` directly.

---

## API

| Type | Operations |
| --- | --- |
| `FieldElement` | Canonical 56-byte encoding; arithmetic, inversion, square roots |
| `Scalar` | Canonical 57-byte encoding; arithmetic, inversion, reduction, sampling |
| `EdwardsPoint` | `Identity`, `Basepoint`, `MultiplyBase`, `Multiply`, `TryFromBytes`, `IsTorsionFree`, group operations |
| `Ed448` | `GeneratePrivateKey`, `GetPublicKey`, `Sign`, `Verify`, `SignPh`, `VerifyPh` |

All types are in namespace `DZen.Ed448`. Field/scalar defaults are zero;
`default(EdwardsPoint)` is invalid and throws on group operations.
`TryFromBytes` accepts any canonical curve point, including identity and
torsion points. **FROST callers must reject identity and require
`IsTorsionFree`** as mandated by RFC 9591. Group arithmetic itself accepts
identity. Scalar reduction never clamps.

`Scalar` encodes an integer modulo the subgroup order, not an EdDSA seed.
`Ed448.GetPublicKey` and signing take a uniformly generated **57-byte seed**;
those APIs perform RFC 8032 hashing and pruning. `SignPh`/`VerifyPh` take the
original message and prehash it internally. Contexts may contain up to 255 bytes.
Verification returns false for invalid public key lengths or encodings and invalid
signature lengths or encodings. Invalid private seed lengths and oversized
contexts throw. Signature verification uses the RFC 8032 cofactored equation,
not FROST's stricter input-validation policy. It does not impose a separate
identity/small-order public-key rejection policy.

Span writers require at least the documented size and leave trailing bytes
untouched. Hashing value types is deliberately unsupported.

---

## Usage

```csharp
using DZen.Ed448;
using System.Security.Cryptography;
using Signatures = DZen.Ed448.Ed448;

byte[] seed = Signatures.GeneratePrivateKey();
try
{
    byte[] publicKey = Signatures.GetPublicKey(seed);
    byte[] signature = Signatures.Sign(seed, "example"u8, "my-protocol"u8);
    bool valid = Signatures.Verify(publicKey, "example"u8, signature, "my-protocol"u8);
}
finally
{
    CryptographicOperations.ZeroMemory(seed);
}

// Protocol-level group operations use subgroup scalars, not seeds.
Scalar scalar = Scalar.FromUInt64(7);
EdwardsPoint point = EdwardsPoint.MultiplyBase(scalar);
byte[] encoded = point.ToBytes();
```

---

## Security considerations

**Experimental and unaudited; not production-qualified.** Fixed-width,
fixed-schedule source code is not a constant-time guarantee for .NET, its
JIT, or any particular processor. No formal verification, generated-code
timing review, or independent cryptographic audit has been performed.

Temporary byte buffers used for seeds and hash outputs are cleared on exit.
This is best effort, not guaranteed erasure: value-type copies, registers,
stack frames, runtime/provider buffers, and caller-owned keys may remain.
Signing snapshots the context and, for pure Ed448, the message so both hash
steps use the same bytes. Snapshots and Ed448ph prehashing are not atomic:
callers must avoid concurrent mutation if they need a specific message or context.
Callers must protect and clear their own secret arrays. Do not log scalar
or field values. Verification vectors establish functional compatibility,
not a security certification. See [SECURITY.md](SECURITY.md).

---

## Building from source

From this directory, using .NET SDK 10 and the .NET 8 and 10 runtimes:

```powershell
dotnet build .\DZen.Ed448.sln -c Release
dotnet test .\DZen.Ed448.sln -c Release
dotnet pack .\src\DZen.Ed448 -c Release -o .\artifacts
```

Tests run on both runtimes and include published vectors, an independent
`BigInteger` arithmetic oracle, boundary encodings, subgroup/torsion checks,
and malformed signatures. Test vectors are checked in; tests need no network.
`tools\import_rfc8032.py` regenerates the JSON from an RFC 8032 text download.

### Rust interoperability tests

The separate interop suite uses the independent Rust `ed448-goldilocks-plus`
0.18.1 implementation. It compares derived public keys and deterministic
signatures and verifies signatures in both directions for Ed448 and Ed448ph,
including contexts of 0, 1, 17 and 255 bytes. Deterministic inputs are generated
separately by Rust and .NET. It also checks changed messages, contexts, modes,
keys, signatures and malformed lengths/scalars. The reference rejects identity
keys, identity R and zero S, and uses an uncofactored verification equation;
this library uses the RFC 8032 cofactored equation. These verification-policy
differences and low-order inputs are not covered by the interop suite.

Install Rust with Cargo and the .NET SDK and runtimes noted above. From this
directory, run (the first Cargo build downloads crates):

```powershell
cargo build --locked --release --manifest-path .\tests\interop-rust\Cargo.toml
$env:ED448_INTEROP_REFERENCE = (Resolve-Path .\tests\interop-rust\target\release\ed448-interop-reference.exe).Path
dotnet test .\tests\DZen.Ed448.InteropTests\DZen.Ed448.InteropTests.csproj -c Release
```

On Unix, use the same commands in a shell, set `ED448_INTEROP_REFERENCE` to the
built `target/release/ed448-interop-reference` executable, and omit `.exe`.
The regular solution tests do not require Rust.

---

## References

- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), sections 5.2, 7.4, 7.5:
  Ed448/Ed448ph algorithms and vectors.
- [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748), section 4.2:
  edwards448 parameters (not an implementation of the X448 protocol).
- [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591), section 6.3 and Appendix E.2:
  FROST backend requirements and compatibility vector.

---

## License

Project code is licensed under [Apache-2.0](LICENSE.txt).
Specifications and factual vector sources are identified in [NOTICE.txt](NOTICE.txt).
