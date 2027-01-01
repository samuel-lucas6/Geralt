using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static partial class Interop
{
    // Unused constants/functions have been omitted
    internal static partial class Libsodium
    {
        internal const int crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES = 32;
        internal const int crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES = 64;
        internal const int crypto_pqsign_slhdsa_sha2128s_BYTES = 7856;
        internal const int crypto_pqsign_slhdsa_sha2128s_SEEDBYTES = 48;
        internal const int crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX = 255;

        [LibraryImport(DllName)]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial nuint crypto_pqsign_slhdsa_sha2128s_publickeybytes();

        [LibraryImport(DllName)]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial nuint crypto_pqsign_slhdsa_sha2128s_secretkeybytes();

        [LibraryImport(DllName)]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial nuint crypto_pqsign_slhdsa_sha2128s_bytes();

        [LibraryImport(DllName)]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial nuint crypto_pqsign_slhdsa_sha2128s_seedbytes();

        [LibraryImport(DllName)]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial nuint crypto_pqsign_slhdsa_sha2128s_contextbytes_max();

        [LibraryImport(DllName)]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int crypto_pqsign_slhdsa_sha2128s_keypair(Span<byte> publicKey, Span<byte> privateKey);

        [LibraryImport(DllName)]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int crypto_pqsign_slhdsa_sha2128s_seed_keypair(Span<byte> publicKey, Span<byte> privateKey, ReadOnlySpan<byte> seed);

        [LibraryImport(DllName)]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int crypto_pqsign_slhdsa_sha2128s_detached_ctx(Span<byte> signature, out ulong signatureLength, ReadOnlySpan<byte> message, ulong messageLength, ReadOnlySpan<byte> context, nuint contextLength, ReadOnlySpan<byte> privateKey);

        [LibraryImport(DllName)]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        internal static partial int crypto_pqsign_slhdsa_sha2128s_verify_detached_ctx(ReadOnlySpan<byte> signature, ReadOnlySpan<byte> message, ulong messageLength, ReadOnlySpan<byte> context, nuint contextLength, ReadOnlySpan<byte> publicKey);
    }
}
