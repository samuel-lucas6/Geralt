#pragma warning disable ECCSEC0001
namespace Geralt.Tests;

[TestClass]
public class X25519Tests
{
    // https://datatracker.ietf.org/doc/html/rfc7748#section-5.2
    // https://datatracker.ietf.org/doc/html/rfc7748#section-6.1
    public static IEnumerable<object[]> Rfc7748TestVectors()
    {
        yield return
        [
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
        ];
        yield return
        [
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"
        ];
        yield return
        [
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        ];
        yield return
        [
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        ];
    }

    // https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/x25519_test.json
    public static IEnumerable<object[]> WycheproofTestVectors()
    {
        // SmallPublicKey/LowOrderPublic/ZeroSharedSecret
        yield return
        [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "88227494038f2bb811d47805bcdf04a2ac585ada7f2f23389bfd4658f9ddd45e",
            "0000000000000000000000000000000000000000000000000000000000000000"
        ];
        yield return
        [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "48232e8972b61c7e61930eb9450b5070eae1c670475685541f0476217e48184f",
            "0100000000000000000000000000000000000000000000000000000000000000"
        ];
        yield return
        [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "e0f978dfcd3a8f1a5093418de54136a584c20b7b349afdf6c0520886f95b1272",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"
        ];
        yield return
        [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "c8fe0df92ae68a03023fc0c9adb9557d31be7feed0d3ab36c558143daf4dbb40",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        ];
    }

    // https://datatracker.ietf.org/doc/html/rfc7748#section-6.1
    public static IEnumerable<object[]> PublicKeyTestVectors()
    {
        yield return
        [
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
        ];
        yield return
        [
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
        ];
    }

    public static IEnumerable<object[]> DeriveSharedKeyTestVectors()
    {
        yield return
        [
            "9d0dbe87b897d843d83556bfe80a417b",
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "",
            ""
        ];
        yield return
        [
            "519fb3af2f3f9e310718cf1f8bdec6e26ab64affe730f0f8b43c43b0e8ee52be",
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "",
            ""
        ];
        yield return
        [
            "322b7be3b9bce4a84fe6e2dea61e8e6d0a98f3e4c60b58bad722b1c855c9db22284901a611708379d0b5b0e40d77ea207624eaab8dd0c95e693fc3ee76c73ccb",
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "",
            ""
        ];
        yield return
        [
            "005564bc3e2b36e0433c3779a4ffda459cd4f922338940b14c648a3d68507123",
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "35313236666232613337343030643261",
            ""
        ];
        yield return
        [
            "9d86883c0f58a9cfc12fad7209a228c5eea452a710602e404fbc9189562ca307",
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "",
            "1f21c2a65b744b2cbe0d72270a708b8c"
        ];
        yield return
        [
            "9d86883c0f58a9cfc12fad7209a228c5eea452a710602e404fbc9189562ca307",
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "00000000000000000000000000000000",
            "1f21c2a65b744b2cbe0d72270a708b8c"
        ];
        yield return
        [
            "a91209efc719601f61c54f74d369fe14f997a29a91b174d5771614b6c9407ad1",
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "",
            "5dbbfd1c5549181aa9319cd71b946757e1f4769aee9568bd360b651a86ea29a2"
        ];
        yield return
        [
            "4b2404b1d63ca672cc43eb8776e9285ac37791036700912e45e37d58dbdc96b2",
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "35313236666232613337343030643261",
            "5dbbfd1c5549181aa9319cd71b946757e1f4769aee9568bd360b651a86ea29a2"
        ];
        yield return
        [
            "354447b415885c25326201b17a365be2d597ef75a95b6991d52d2e864c06a0ba",
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "",
            "871f4dcab454942a480381f59e34d3ed3cb0db4a70c575a984554c2af75b022aa02040644460daef8e64fe442e374be9b861ae142244412f76dbbb523f714eed"
        ];
    }

    public static IEnumerable<object[]> KeyPairInvalidParameterSizes()
    {
        yield return [X25519.PublicKeySize + 1, X25519.PrivateKeySize];
        yield return [X25519.PublicKeySize - 1, X25519.PrivateKeySize];
        yield return [X25519.PublicKeySize, X25519.PrivateKeySize + 1];
        yield return [X25519.PublicKeySize, X25519.PrivateKeySize - 1];
    }

    public static IEnumerable<object[]> SharedKeyInvalidParameterSizes()
    {
        yield return [X25519.MaxSharedKeySize + 1, X25519.PrivateKeySize, X25519.PublicKeySize, X25519.PersonalizationSize, X25519.PreSharedKeySize];
        yield return [X25519.MinSharedKeySize - 1, X25519.PrivateKeySize, X25519.PublicKeySize, X25519.PersonalizationSize, X25519.PreSharedKeySize];
        yield return [X25519.SharedKeySize, X25519.PrivateKeySize + 1, X25519.PublicKeySize, X25519.PersonalizationSize, X25519.PreSharedKeySize];
        yield return [X25519.SharedKeySize, X25519.PrivateKeySize - 1, X25519.PublicKeySize, X25519.PersonalizationSize, X25519.PreSharedKeySize];
        yield return [X25519.SharedKeySize, X25519.PrivateKeySize, X25519.PublicKeySize + 1, X25519.PersonalizationSize, X25519.PreSharedKeySize];
        yield return [X25519.SharedKeySize, X25519.PrivateKeySize, X25519.PublicKeySize - 1, X25519.PersonalizationSize, X25519.PreSharedKeySize];
        yield return [X25519.SharedKeySize, X25519.PrivateKeySize, X25519.PublicKeySize, X25519.PersonalizationSize + 1, X25519.PreSharedKeySize];
        yield return [X25519.SharedKeySize, X25519.PrivateKeySize, X25519.PublicKeySize, X25519.PersonalizationSize - 1, X25519.PreSharedKeySize];
        yield return [X25519.SharedKeySize, X25519.PrivateKeySize, X25519.PublicKeySize, X25519.PersonalizationSize, X25519.MaxPreSharedKeySize + 1];
        yield return [X25519.SharedKeySize, X25519.PrivateKeySize, X25519.PublicKeySize, X25519.PersonalizationSize, X25519.MinPreSharedKeySize - 1];
    }

    [TestMethod]
    public void Constants_Valid()
    {
        Assert.AreEqual((int)Interop.Libsodium.crypto_kx_publickeybytes(), X25519.PublicKeySize);
        Assert.AreEqual((int)Interop.Libsodium.crypto_kx_secretkeybytes(), X25519.PrivateKeySize);
        Assert.AreEqual((int)Interop.Libsodium.crypto_kx_seedbytes(), X25519.SeedSize);
        Assert.AreEqual((int)Interop.Libsodium.crypto_scalarmult_curve25519_bytes(), X25519.SharedSecretSize);
        Assert.AreEqual((int)Interop.Libsodium.crypto_kx_sessionkeybytes(), X25519.SharedKeySize);
        Assert.AreEqual((int)Interop.Libsodium.crypto_generichash_blake2b_bytes_min(), X25519.MinSharedKeySize);
        Assert.AreEqual((int)Interop.Libsodium.crypto_generichash_blake2b_bytes_max(), X25519.MaxSharedKeySize);
        Assert.AreEqual((int)Interop.Libsodium.crypto_generichash_blake2b_personalbytes(), X25519.PersonalizationSize);
        Assert.AreEqual((int)Interop.Libsodium.crypto_generichash_blake2b_keybytes(), X25519.PreSharedKeySize);
        Assert.AreEqual((int)Interop.Libsodium.crypto_generichash_blake2b_keybytes_min(), X25519.MinPreSharedKeySize);
        Assert.AreEqual((int)Interop.Libsodium.crypto_generichash_blake2b_keybytes_max(), X25519.MaxPreSharedKeySize);
    }

    [TestMethod]
    public void GenerateKeyPair_Valid()
    {
        Span<byte> pk = stackalloc byte[X25519.PublicKeySize];
        Span<byte> sk = stackalloc byte[X25519.PrivateKeySize];

        X25519.GenerateKeyPair(pk, sk);

        Assert.IsFalse(pk.SequenceEqual(new byte[pk.Length]));
        Assert.IsFalse(sk.SequenceEqual(new byte[sk.Length]));
    }

    [TestMethod]
    [DynamicData(nameof(KeyPairInvalidParameterSizes))]
    public void GenerateKeyPair_Invalid(int publicKeySize, int privateKeySize)
    {
        var pk = new byte[publicKeySize];
        var sk = new byte[privateKeySize];

        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => X25519.GenerateKeyPair(pk, sk));
    }

    [TestMethod]
    [DataRow("10c84ef255d4682177b9d0b43d753552fbc6b0f2cf735e6b45cba18fa1f05444", "471cfd04edcbcb7f4174a88e9c9569b9aa9464254c3d5373ff6775cb22e7483f", "b589764bb6395e13788436f93f4eaa4c858900b6a12328e8626ded5b39d2c7e9")]
    public void GenerateKeyPair_Seed_Valid(string publicKey, string privateKey, string seed)
    {
        Span<byte> pk = stackalloc byte[X25519.PublicKeySize];
        Span<byte> sk = stackalloc byte[X25519.PrivateKeySize];
        Span<byte> s = Convert.FromHexString(seed);

        X25519.GenerateKeyPair(pk, sk, s);

        Assert.AreEqual(publicKey, Convert.ToHexString(pk).ToLower());
        Assert.AreEqual(privateKey, Convert.ToHexString(sk).ToLower());
    }

    [TestMethod]
    [DynamicData(nameof(KeyPairInvalidParameterSizes))]
    [DataRow(X25519.PublicKeySize, X25519.PrivateKeySize, X25519.SeedSize + 1)]
    [DataRow(X25519.PublicKeySize, X25519.PrivateKeySize, X25519.SeedSize - 1)]
    public void GenerateKeyPair_Seed_Invalid(int publicKeySize, int privateKeySize, int seedSize = X25519.SeedSize)
    {
        var pk = new byte[publicKeySize];
        var sk = new byte[privateKeySize];
        var s = new byte[seedSize];

        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => X25519.GenerateKeyPair(pk, sk, s));
    }

    [TestMethod]
    [DynamicData(nameof(PublicKeyTestVectors))]
    public void ComputePublicKey_Valid(string publicKey, string privateKey)
    {
        Span<byte> pk = stackalloc byte[X25519.PublicKeySize];
        Span<byte> sk = Convert.FromHexString(privateKey);

        X25519.ComputePublicKey(pk, sk);

        Assert.AreEqual(publicKey, Convert.ToHexString(pk).ToLower());
    }

    [TestMethod]
    [DynamicData(nameof(KeyPairInvalidParameterSizes))]
    public void ComputePublicKey_Invalid(int publicKeySize, int privateKeySize)
    {
        var pk = new byte[publicKeySize];
        var sk = new byte[privateKeySize];

        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => X25519.ComputePublicKey(pk, sk));
    }

    [TestMethod]
    [DynamicData(nameof(Rfc7748TestVectors))]
    public void ComputeSharedSecret_Valid(string sharedSecret, string senderPrivateKey, string recipientPublicKey)
    {
        Span<byte> ss = stackalloc byte[X25519.SharedSecretSize];
        Span<byte> sk = Convert.FromHexString(senderPrivateKey);
        Span<byte> pk = Convert.FromHexString(recipientPublicKey);

        X25519.ComputeSharedSecret(ss, sk, pk);

        Assert.AreEqual(sharedSecret, Convert.ToHexString(ss).ToLower());
    }

    [TestMethod]
    [DynamicData(nameof(WycheproofTestVectors))]
    public void ComputeSharedSecret_Tampered(string sharedSecret, string senderPrivateKey, string recipientPublicKey)
    {
        var ss = new byte[X25519.SharedSecretSize];
        var sk = Convert.FromHexString(senderPrivateKey);
        var pk = Convert.FromHexString(recipientPublicKey);

        Assert.ThrowsExactly<CryptographicException>(() => X25519.ComputeSharedSecret(ss, sk, pk));
    }

    [TestMethod]
    [DataRow(X25519.SharedSecretSize + 1, X25519.PrivateKeySize, X25519.PublicKeySize)]
    [DataRow(X25519.SharedSecretSize - 1, X25519.PrivateKeySize, X25519.PublicKeySize)]
    [DataRow(X25519.SharedSecretSize, X25519.PrivateKeySize + 1, X25519.PublicKeySize)]
    [DataRow(X25519.SharedSecretSize, X25519.PrivateKeySize - 1, X25519.PublicKeySize)]
    [DataRow(X25519.SharedSecretSize, X25519.PrivateKeySize, X25519.PublicKeySize + 1)]
    [DataRow(X25519.SharedSecretSize, X25519.PrivateKeySize, X25519.PublicKeySize - 1)]
    public void ComputeSharedSecret_Invalid(int sharedSecretSize, int senderPrivateKeySize, int recipientPublicKeySize)
    {
        var ss = new byte[sharedSecretSize];
        var sk = new byte[senderPrivateKeySize];
        var pk = new byte[recipientPublicKeySize];

        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => X25519.ComputeSharedSecret(ss, sk, pk));
    }

    [TestMethod]
    [DynamicData(nameof(DeriveSharedKeyTestVectors))]
    public void DeriveSharedKey_Valid(string sharedKey, string senderPrivateKey, string recipientPublicKey, string recipientPrivateKey, string senderPublicKey, string personalization, string preSharedKey)
    {
        Span<byte> sss = stackalloc byte[sharedKey.Length / 2];
        Span<byte> ssk = Convert.FromHexString(senderPrivateKey);
        Span<byte> rpk = Convert.FromHexString(recipientPublicKey);
        Span<byte> rss = stackalloc byte[sharedKey.Length / 2];
        Span<byte> rsk = Convert.FromHexString(recipientPrivateKey);
        Span<byte> spk = Convert.FromHexString(senderPublicKey);
        Span<byte> p = Convert.FromHexString(personalization);
        Span<byte> psk = Convert.FromHexString(preSharedKey);

        X25519.DeriveSenderSharedKey(sss, ssk, rpk, p, psk);
        X25519.DeriveRecipientSharedKey(rss, rsk, spk, p, psk);

        Assert.AreEqual(sharedKey, Convert.ToHexString(sss).ToLower());
        Assert.AreEqual(sharedKey, Convert.ToHexString(rss).ToLower());
    }

    [TestMethod]
    [DynamicData(nameof(SharedKeyInvalidParameterSizes))]
    public void DeriveSharedKey_Invalid(int sharedKeySize, int privateKeySize, int publicKeySize, int personalizationSize, int preSharedKeySize)
    {
        var ss = new byte[sharedKeySize];
        var sk = new byte[privateKeySize];
        var pk = new byte[publicKeySize];
        var p = new byte[personalizationSize];
        var psk = new byte[preSharedKeySize];

        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => X25519.DeriveSenderSharedKey(ss, sk, pk, p, psk));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => X25519.DeriveRecipientSharedKey(ss, sk, pk, p, psk));
    }
}
