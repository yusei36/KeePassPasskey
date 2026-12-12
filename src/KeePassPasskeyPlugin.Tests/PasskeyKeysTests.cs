// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using KeePassLib.Security;
using KeePassPasskey.Passkey;
using KeePassPasskey.Passkey.Algorithms;
using KeePassPasskeyShared.Passkey;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using PeterO.Cbor;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class PasskeyKeysTests
{
	private static readonly byte[] Data = Encoding.ASCII.GetBytes("authenticatorData || clientDataHash");

	// RFC 8410 section 10.3 example key, i.e. one written by another implementation.
	internal const string Rfc8410Ed25519Pem =
		"-----BEGIN PRIVATE KEY-----\n" +
		"MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n" +
		"-----END PRIVATE KEY-----";

	// Written by OpenSSL 1.1.1 (ecparam -genkey -noout, genrsa, ec -pubout, rsa -pubout), i.e. by another implementation.
	internal const string OpenSslSec1P256Pem =
		"-----BEGIN EC PRIVATE KEY-----\n" +
		"MHcCAQEEILaumJgSadEpaLvXnbMbq2DvPuxeNds+CqGmy5vpaTZfoAoGCCqGSM49\n" +
		"AwEHoUQDQgAEXmgw4iZA9ZFOO2bjuwy0KSAdYB+kgLfVy99sRXYS1c653h7sFbns\n" +
		"wyNHUGMElUvw/5L5nycNR9vH0cI+fBprYA==\n" +
		"-----END EC PRIVATE KEY-----";

	private const string OpenSslP256PublicPem =
		"-----BEGIN PUBLIC KEY-----\n" +
		"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXmgw4iZA9ZFOO2bjuwy0KSAdYB+k\n" +
		"gLfVy99sRXYS1c653h7sFbnswyNHUGMElUvw/5L5nycNR9vH0cI+fBprYA==\n" +
		"-----END PUBLIC KEY-----";

	internal const string OpenSslPkcs1RsaPem =
		"-----BEGIN RSA PRIVATE KEY-----\n" +
		"MIIEpAIBAAKCAQEA00xHOJSV+nOQWB4nvTLrnO+Vr4EovGxgq4hwbxbZgoUqXYj1\n" +
		"s6YrSTZohLNhz8l9ATsBxLSVKKPPHGBzs6btoAG15BjHYvi5eh17aaqAUeaZA/aT\n" +
		"KBE/kejHrR1UpJiDOZf8Dn2z9LIHd81Ytwb6K3Af2KxWUp2EyYOw5jLdheJyvqrn\n" +
		"HODjXUb8BWty3LiQbs4y+PrVvBITSZFLgLoYp2ZeAlvQD/mU8pe7W45Kjpn5SH4P\n" +
		"OrRGNEr4ACqNYztpBlqs76w86YVYPuwYQxLZuqMi8JLlkoBX+vSBs6QTEjq3524m\n" +
		"AJxvVAipL0zaVX2yGXF9HM6h5BG9ux8tZO1qPQIDAQABAoIBAHKKGNl9Akf/uTFr\n" +
		"N1OCdOJfpZ67vx9VCJozne86TbJJCYwmoDpAS5qmWcYFj3IZ4R93ox/EXE7pbW4O\n" +
		"gunSBWIFS1pYbE0kUzb1IF9JQ8Ih5LSXR3Ii13j63LLlAWswGYJw9vvL/G8ayp2Q\n" +
		"vRSKPbaqUzkbQrgKF189eflvfVIDUJLgstVsUiqA99CEzynM0rpP2hKCqdeDTzfd\n" +
		"X/i1XrPiVRiD4qYF7WfX0jEnEVWMN8jRaYAI+71he5xLo0ou+6nD8ONZW4KRjDpN\n" +
		"Rmw+5KujVPiKFD0/jpbUVyzOuXXrc9TIz0YAM0ToEG88ZBT5DRZgN8jbFOg2fCMd\n" +
		"qfOiLqkCgYEA81nSstGp9yHj9SdCXdqSwLqavN6Xrq/9l7Kmoi8OfeMaFHU0SMBa\n" +
		"oOIfpYJKlR62ZIrbUKvifetMKQn1pF50nQoIZtmRaUeZ3gIRULBdCDuw4rT9/+Yc\n" +
		"LfrRAFtDBJ72ewDCcgzpufnhTf/W/dlwkzuUFd8hyMDZy/XLTCRBJBsCgYEA3kfw\n" +
		"eeNs8RyYO8rUWzgbM0hSu4mSCDusqwLJOg7VEnMByOO4WJ3qw7a7M6GYqfI/opj9\n" +
		"6YnUVbxw30NnFNFlWBfwBckDalqAN8GfEMZlghixeqU6cSSaYhMkMm5uIE1T4G6d\n" +
		"Qv/Z5lv9JfPcZJw9TKSrMNelg6LpvhPySecwIIcCgYEAvVEO2rDEAo/qESm2tt85\n" +
		"Nhi2EuM0q+Ecb2y7uAbVxlfsTSgVQdfraaghKJihPzuCd9uS3UKrVHy+ZlrqMDKP\n" +
		"lDBe8uyl9HqQmKeRIu3homsVpHlb9T3mhFrRR+63x5uHc4/WtfWXy2g7wHudnSUR\n" +
		"MGm0PgO1+8EUb1lMDHNT/isCgYEAx3fxMcBH0/rgFdAHTrCDoDqHm6lxdZfvdCr0\n" +
		"3vfOd1bjRB4uIL/dm7HQPh4GfINaXZRDTx6TgDixZXj7+O+LrUkV6GsheIAsTVyg\n" +
		"XJJdJyj3o2LAliXNsLMSqXr1smESIvXAhA5KwPDNtBApN9QJIk0nHpZ1/jHk5eDK\n" +
		"bU1cn+MCgYA+X4UgzTA6qZQmbNFDC4tJ76AeGlVg8cLla5veuysgXpM2IzPAgbhK\n" +
		"40jhIvJv+0DDaFd5ui9zDLDeNuTce9kCAj217ZW97i51bKdYDzJTaUqpm3nxzjp+\n" +
		"y1nR6BqWNF47PLEIkiL53CKyTXjBiKs5V9SnFRRg0ML9J71V4YzFpg==\n" +
		"-----END RSA PRIVATE KEY-----";

	private const string OpenSslRsaPublicPem =
		"-----BEGIN PUBLIC KEY-----\n" +
		"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA00xHOJSV+nOQWB4nvTLr\n" +
		"nO+Vr4EovGxgq4hwbxbZgoUqXYj1s6YrSTZohLNhz8l9ATsBxLSVKKPPHGBzs6bt\n" +
		"oAG15BjHYvi5eh17aaqAUeaZA/aTKBE/kejHrR1UpJiDOZf8Dn2z9LIHd81Ytwb6\n" +
		"K3Af2KxWUp2EyYOw5jLdheJyvqrnHODjXUb8BWty3LiQbs4y+PrVvBITSZFLgLoY\n" +
		"p2ZeAlvQD/mU8pe7W45Kjpn5SH4POrRGNEr4ACqNYztpBlqs76w86YVYPuwYQxLZ\n" +
		"uqMi8JLlkoBX+vSBs6QTEjq3524mAJxvVAipL0zaVX2yGXF9HM6h5BG9ux8tZO1q\n" +
		"PQIDAQAB\n" +
		"-----END PUBLIC KEY-----";

	internal const string OpenSslSec1Secp256k1Pem =
		"-----BEGIN EC PRIVATE KEY-----\n" +
		"MHQCAQEEIJyQopSTwdwLQp6JvMEZDJ/2jVJ/p6bkcwtTOFXja3evoAcGBSuBBAAK\n" +
		"oUQDQgAE8aqFTsrC7cZddd8osKzH0Fl6WTCCb7yqOQGkFnkeCYgCUjH85uaf0P8C\n" +
		"IgOpAvBfs8S3otUUSQy1yaZ6s0kSag==\n" +
		"-----END EC PRIVATE KEY-----";

	internal const string OpenSslEncryptedSec1Pem =
		"-----BEGIN EC PRIVATE KEY-----\n" +
		"Proc-Type: 4,ENCRYPTED\n" +
		"DEK-Info: AES-128-CBC,B1FCDD2C71B9C27C34BCBEA50D8043C8\n" +
		"\n" +
		"UWhS8g3OSh7lRyLTfhP81DcAukHjmH84X8n3B5RPUBnofeUr2vLrxgM2nt9KePlk\n" +
		"GKOf7bmHu8yv6iOD72FGV4dtZh5F5sJW9i+StB90Ozf7afFo1rd5FtbAnObxOYN2\n" +
		"3h/qc4oPdRbcBKfvh9PHsaVv4oao6Hw9iMA4yPO/aZU=\n" +
		"-----END EC PRIVATE KEY-----";

	public static TheoryData<PasskeyAlgorithm> Algorithms => new()
	{
		PasskeyAlgorithm.ES256,
		PasskeyAlgorithm.EdDSA,
		PasskeyAlgorithm.RS256,
		PasskeyAlgorithm.ES384,
		PasskeyAlgorithm.ES512,
		PasskeyAlgorithm.MLDSA44,
		PasskeyAlgorithm.MLDSA65,
		PasskeyAlgorithm.MLDSA87,
	};

	public static TheoryData<PasskeyAlgorithm> MLDsaAlgorithms => new()
	{
		PasskeyAlgorithm.MLDSA44,
		PasskeyAlgorithm.MLDSA65,
		PasskeyAlgorithm.MLDSA87,
	};

	// Also proves ProtectedString copies its input, since the export zeroes the buffer it passed in.
	[Theory]
	[MemberData(nameof(Algorithms))]
	public void GenerateKeyPair_SignatureVerifiesWithPublicKey(PasskeyAlgorithm alg)
	{
		var (privateKey, coseKey) = PasskeyKeys.GenerateKeyPair(alg);

		byte[] signature = PasskeyKeys.Sign(privateKey, Data);

		Assert.True(Verify(alg, coseKey, Data, signature));
	}

	[Theory]
	[MemberData(nameof(Algorithms))]
	public void GenerateKeyPair_StoresProtectedPkcs8Pem(PasskeyAlgorithm alg)
	{
		var (privateKey, _) = PasskeyKeys.GenerateKeyPair(alg);

		Assert.True(privateKey.IsProtected);
		string pem = privateKey.ReadString();
		Assert.StartsWith("-----BEGIN PRIVATE KEY-----\r\n", pem);
		Assert.EndsWith("\r\n-----END PRIVATE KEY-----\r\n", pem);
		Assert.All(pem.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries), line => Assert.True(line.Length <= 64));
	}

	// Verifies against the original public key, since hedged ML-DSA signatures differ on every call.
	[Theory]
	[MemberData(nameof(Algorithms))]
	public void Sign_LfLineEndingsWithoutTrailingNewline_LoadsSameKey(PasskeyAlgorithm alg)
	{
		var (privateKey, coseKey) = PasskeyKeys.GenerateKeyPair(alg);
		var relaxed = new ProtectedString(true, privateKey.ReadString().Replace("\r\n", "\n").TrimEnd());

		Assert.True(Verify(alg, coseKey, Data, PasskeyKeys.Sign(relaxed, Data)));
	}

	[Theory]
	[MemberData(nameof(MLDsaAlgorithms))]
	public void GenerateKeyPair_MLDsa_ReturnsAkpCoseKeyWithPublicKeyOnly(PasskeyAlgorithm alg)
	{
		var (_, coseKey) = PasskeyKeys.GenerateKeyPair(alg);

		var map = CBORObject.DecodeFromBytes(coseKey);

		Assert.Equal(3, map.Count);
		Assert.Equal(7, map[CBORObject.FromObject(1)].AsInt32());          // kty: AKP
		Assert.Equal((int)alg, map[CBORObject.FromObject(3)].AsInt32());
		Assert.Equal(MLDsaPublicKeyLength(alg), map[CBORObject.FromObject(-1)].GetByteString().Length);
	}

	// Coordinates are padded to the field size, 66 bytes for P-521.
	[Theory]
	[InlineData(PasskeyAlgorithm.ES256, 1, 32)]
	[InlineData(PasskeyAlgorithm.ES384, 2, 48)]
	[InlineData(PasskeyAlgorithm.ES512, 3, 66)]
	public void GenerateKeyPair_Ecdsa_ReturnsEc2CoseKey(PasskeyAlgorithm alg, int coseCurve, int coordinateLength)
	{
		var map = CBORObject.DecodeFromBytes(PasskeyKeys.GenerateKeyPair(alg).coseKey);

		Assert.Equal(5, map.Count);
		Assert.Equal(2, map[CBORObject.FromObject(1)].AsInt32());   // kty: EC2
		Assert.Equal(coseCurve, map[CBORObject.FromObject(-1)].AsInt32());
		Assert.Equal(coordinateLength, map[CBORObject.FromObject(-2)].GetByteString().Length);
		Assert.Equal(coordinateLength, map[CBORObject.FromObject(-3)].GetByteString().Length);
	}

	[Fact]
	public void GenerateKeyPair_EdDSA_ReturnsOkpCoseKey()
	{
		var map = CBORObject.DecodeFromBytes(PasskeyKeys.GenerateKeyPair(PasskeyAlgorithm.EdDSA).coseKey);

		Assert.Equal(4, map.Count);
		Assert.Equal(1, map[CBORObject.FromObject(1)].AsInt32());   // kty: OKP
		Assert.Equal(6, map[CBORObject.FromObject(-1)].AsInt32());  // crv: Ed25519
		Assert.Equal(32, map[CBORObject.FromObject(-2)].GetByteString().Length);
	}

	[Fact]
	public void GenerateKeyPair_RS256_ReturnsRsaCoseKey()
	{
		var map = CBORObject.DecodeFromBytes(PasskeyKeys.GenerateKeyPair(PasskeyAlgorithm.RS256).coseKey);

		Assert.Equal(4, map.Count);
		Assert.Equal(3, map[CBORObject.FromObject(1)].AsInt32());   // kty: RSA
		Assert.Equal(384, map[CBORObject.FromObject(-1)].GetByteString().Length);
		Assert.Equal(new byte[] { 1, 0, 1 }, map[CBORObject.FromObject(-2)].GetByteString());
	}

	// RFC 9881 seed-only: SEQUENCE { 0, AlgorithmIdentifier { OID }, OCTET STRING { [0] 32-byte seed } }.
	[Theory]
	[MemberData(nameof(MLDsaAlgorithms))]
	public void GenerateKeyPair_MLDsa_StoresSeedOnlyPkcs8(PasskeyAlgorithm alg)
	{
		var (privateKey, _) = PasskeyKeys.GenerateKeyPair(alg);

		var info = PrivateKeyInfo.GetInstance(PrivateKeyPem.DecodePem(privateKey.ReadUtf8(), "PRIVATE KEY"));

		Assert.Equal(MLDsaOid(alg), info.PrivateKeyAlgorithm.Algorithm.Id);
		var seed = Asn1TaggedObject.GetInstance(info.ParsePrivateKey());
		Assert.Equal(0, seed.TagNo);
		Assert.Equal(32, Asn1OctetString.GetInstance(seed, false).GetOctets().Length);
	}

	[Theory]
	[MemberData(nameof(MLDsaAlgorithms))]
	public void Sign_MLDsa_IsHedged(PasskeyAlgorithm alg)
	{
		var (privateKey, coseKey) = PasskeyKeys.GenerateKeyPair(alg);

		byte[] first = PasskeyKeys.Sign(privateKey, Data);
		byte[] second = PasskeyKeys.Sign(privateKey, Data);

		Assert.NotEqual(first, second);
		Assert.Equal(MLDsaSignatureLength(alg), first.Length);
		Assert.True(Verify(alg, coseKey, Data, second));
	}

	// Keys written by other tools in the other two RFC 9881 forms must load too.
	[Theory]
	[InlineData(PasskeyAlgorithm.MLDSA44, MLDsaPrivateKeyParameters.Format.EncodingOnly)]
	[InlineData(PasskeyAlgorithm.MLDSA65, MLDsaPrivateKeyParameters.Format.SeedAndEncoding)]
	[InlineData(PasskeyAlgorithm.MLDSA87, MLDsaPrivateKeyParameters.Format.EncodingOnly)]
	public void Sign_ForeignMLDsaPkcs8Forms_VerifiesWithPublicKey(PasskeyAlgorithm alg, MLDsaPrivateKeyParameters.Format format)
	{
		var (privateKey, coseKey) = PasskeyKeys.GenerateKeyPair(alg);
		var key = ((MLDsaPrivateKeyParameters)ReadPem(privateKey.ReadString())).WithPreferredFormat(format);
		byte[] der = PrivateKeyInfoFactory.CreatePrivateKeyInfo(key).GetEncoded();
		var foreign = new ProtectedString(true, PrivateKeyPem.EncodePem(der, "PRIVATE KEY"));

		Assert.True(Verify(alg, coseKey, Data, PasskeyKeys.Sign(foreign, Data)));
	}

	// RFC 9881 appendix C: the seed-only keys for seed 00..1f, and the SHA-256 of the raw public key (C.2) and of the
	// expanded PKCS#8 key (C.1.x.2). Catches a BouncyCastle update that changes key derivation or the stored format.
	[Theory]
	[InlineData(PasskeyAlgorithm.MLDSA44, "MDQCAQAwCwYJYIZIAWUDBAMRBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
		"9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46", "35cb529103b3a9ed502fecb438a671ff11bb05fb4afa99301d06240883a74106")]
	[InlineData(PasskeyAlgorithm.MLDSA65, "MDQCAQAwCwYJYIZIAWUDBAMSBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
		"d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9", "fae10810e47ed4b41851065b40bb60547e816ebf31b0738b4ed4af57337706ec")]
	[InlineData(PasskeyAlgorithm.MLDSA87, "MDQCAQAwCwYJYIZIAWUDBAMTBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
		"91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd", "8e2e40f141d1d6788d074de4124a744ee3106697ae6c01faccf855510079ecb3")]
	public void Sign_Rfc9881SeedKey_MatchesRfcVectors(PasskeyAlgorithm alg, string seedPkcs8, string publicKeySha256, string expandedPkcs8Sha256)
	{
		var pem = new ProtectedString(true, "-----BEGIN PRIVATE KEY-----\n" + seedPkcs8 + "\n-----END PRIVATE KEY-----");
		var key = (MLDsaPrivateKeyParameters)PrivateKeyPem.Load(pem);
		var algorithm = SigningAlgorithms.Get(alg);

		Assert.Equal(publicKeySha256, Sha256Hex(key.GetPublicKey().GetEncoded()));
		Assert.Equal(expandedPkcs8Sha256, Sha256Hex(PrivateKeyInfoFactory.CreatePrivateKeyInfo(
			key.WithPreferredFormat(MLDsaPrivateKeyParameters.Format.EncodingOnly)).GetEncoded()));
		Assert.Equal(Convert.FromBase64String(seedPkcs8), algorithm.ToPrivateKeyInfo(key).GetEncoded());
		Assert.True(Verify(alg, algorithm.BuildCoseKey(key.GetPublicKey()), Data, PasskeyKeys.Sign(pem, Data)));
	}

	private static string Sha256Hex(byte[] data)
	{
		using var sha = SHA256.Create();
		return Org.BouncyCastle.Utilities.Encoders.Hex.ToHexString(sha.ComputeHash(data));
	}

	// A HashML-DSA key (OID id-hash-ml-dsa-*-with-sha512) loads as an ML-DSA key with prehash
	// parameters; it must be refused with a message that names it, not signed as pure ML-DSA.
	[Fact]
	public void Sign_HashMLDsaKey_ThrowsNamingHashMLDsa()
	{
		var gen = new MLDsaKeyPairGenerator();
		gen.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), MLDsaParameters.ml_dsa_65_with_sha512));
		var key = (MLDsaPrivateKeyParameters)gen.GenerateKeyPair().Private;
		byte[] der = PrivateKeyInfoFactory.CreatePrivateKeyInfo(key).GetEncoded();
		var hashKey = new ProtectedString(true, PrivateKeyPem.EncodePem(der, "PRIVATE KEY"));

		var ex = Assert.Throws<CryptographicException>(() => PasskeyKeys.Sign(hashKey, Data));
		Assert.Contains("HashML-DSA", ex.Message);
	}

	[Fact]
	public void Sign_ForeignEd25519Pkcs8Key_VerifiesWithDerivedPublicKey()
	{
		var privateKey = new ProtectedString(true, Rfc8410Ed25519Pem);
		var parsed = (Ed25519PrivateKeyParameters)ReadPem(Rfc8410Ed25519Pem);

		byte[] signature = PasskeyKeys.Sign(privateKey, Data);

		var verifier = new Ed25519Signer();
		verifier.Init(false, parsed.GeneratePublicKey());
		verifier.BlockUpdate(Data, 0, Data.Length);
		Assert.True(verifier.VerifySignature(signature));
	}

	[Theory]
	[InlineData(PasskeyAlgorithm.ES256)]
	[InlineData(PasskeyAlgorithm.ES384)]
	[InlineData(PasskeyAlgorithm.ES512)]
	[InlineData(PasskeyAlgorithm.RS256)]
	public void Sign_NonPkcs8Pem_FallsBackToSameKey(PasskeyAlgorithm alg)
	{
		var (privateKey, _) = PasskeyKeys.GenerateKeyPair(alg);
		var key = ReadPem(privateKey.ReadString());
		var sw = new StringWriter();
		new PemWriter(sw).WriteObject(key);
		Assert.DoesNotContain("BEGIN PRIVATE KEY", sw.ToString());

		var legacy = new ProtectedString(true, sw.ToString());

		Assert.Equal(PasskeyKeys.Sign(privateKey, Data), PasskeyKeys.Sign(legacy, Data));
	}

	// A key written by another implementation is signed with the hash its curve calls for.
	[Theory]
	[InlineData("P-384", 384)]
	[InlineData("P-521", 512)]
	public void Sign_ForeignEcKey_UsesCurveHash(string curveName, int digestBits)
	{
		var (key, pem) = ForeignEcKey(NistNamedCurves.GetOid(curveName), NistNamedCurves.GetByName(curveName));

		byte[] signature = PasskeyKeys.Sign(pem, Data);

		var verifier = new DsaDigestSigner(new ECDsaSigner(), digestBits == 384 ? new Sha384Digest() : new Sha512Digest());
		verifier.Init(false, new ECPublicKeyParameters(key.Parameters.G.Multiply(key.D).Normalize(), key.Parameters));
		verifier.BlockUpdate(Data, 0, Data.Length);
		Assert.True(verifier.VerifySignature(signature));
	}

	[Fact]
	public void Sign_Sec1KeyWithoutCurve_Throws()
	{
		var sec1 = new ECPrivateKeyStructure(256, new BigInteger(1, Enumerable.Repeat((byte)7, 32).ToArray()));
		var pem = new ProtectedString(true, PrivateKeyPem.EncodePem(sec1.GetEncoded(), "EC PRIVATE KEY"));

		Assert.Throws<CryptographicException>(() => PasskeyKeys.Sign(pem, Data));
	}

	[Fact]
	public void Sign_UnsupportedPemLabel_Throws()
	{
		var pem = new ProtectedString(true, PrivateKeyPem.EncodePem(new byte[] { 0x30, 0x00 }, "DSA PRIVATE KEY"));

		Assert.Throws<CryptographicException>(() => PasskeyKeys.Sign(pem, Data));
	}

	[Fact]
	public void Sign_OpenSslSec1Key_Verifies()
		=> AssertVerifies(OpenSslSec1P256Pem, OpenSslP256PublicPem, new DsaDigestSigner(new ECDsaSigner(), new Sha256Digest()));

	[Fact]
	public void Sign_OpenSslPkcs1Key_Verifies()
		=> AssertVerifies(OpenSslPkcs1RsaPem, OpenSslRsaPublicPem, new RsaDigestSigner(new Sha256Digest()));

	private static void AssertVerifies(string privatePem, string publicPem, ISigner verifier)
	{
		byte[] signature = PasskeyKeys.Sign(new ProtectedString(true, privatePem), Data);

		verifier.Init(false, ReadPem(publicPem));
		verifier.BlockUpdate(Data, 0, Data.Length);
		Assert.True(verifier.VerifySignature(signature));
	}

	[Theory]
	[InlineData(OpenSslSec1Secp256k1Pem)]
	[InlineData(OpenSslEncryptedSec1Pem)]
	public void Sign_UnusableSec1Key_Throws(string pem)
	{
		Assert.Throws<CryptographicException>(() => PasskeyKeys.Sign(new ProtectedString(true, pem), Data));
	}

	[Theory]
	[InlineData("PRIVATE KEY")]
	[InlineData("EC PRIVATE KEY")]
	[InlineData("RSA PRIVATE KEY")]
	public void Sign_MalformedDer_Throws(string label)
	{
		var pem = new ProtectedString(true, PrivateKeyPem.EncodePem(new byte[] { 0x30, 0x03, 0x02, 0x01 }, label));

		Assert.Throws<CryptographicException>(() => PasskeyKeys.Sign(pem, Data));
	}

	// Passkeys created before the 3072-bit default keep their 2048-bit key.
	[Fact]
	public void Sign_Rsa2048Key_Verifies()
	{
		var gen = new RsaKeyPairGenerator();
		gen.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(65537), new SecureRandom(), 2048, 80));
		var pair = gen.GenerateKeyPair();
		byte[] der = PrivateKeyInfoFactory.CreatePrivateKeyInfo(pair.Private).GetEncoded();
		var rsa2048 = new ProtectedString(true, PrivateKeyPem.EncodePem(der, "PRIVATE KEY"));

		byte[] signature = PasskeyKeys.Sign(rsa2048, Data);

		Assert.Equal(256, signature.Length);
		var verifier = new RsaDigestSigner(new Sha256Digest());
		verifier.Init(false, pair.Public);
		verifier.BlockUpdate(Data, 0, Data.Length);
		Assert.True(verifier.VerifySignature(signature));
	}

	// An EC key on a curve no passkey algorithm uses is refused rather than signed with a guessed hash.
	[Fact]
	public void Sign_Secp256k1Key_Throws()
	{
		var (_, pem) = ForeignEcKey(SecObjectIdentifiers.SecP256k1, SecNamedCurves.GetByName("secp256k1"));

		Assert.Throws<CryptographicException>(() => PasskeyKeys.Sign(pem, Data));
	}

	private static (ECPrivateKeyParameters key, ProtectedString pem) ForeignEcKey(DerObjectIdentifier oid, X9ECParameters curve)
	{
		var gen = new ECKeyPairGenerator();
		gen.Init(new ECKeyGenerationParameters(new ECNamedDomainParameters(oid, curve), new SecureRandom()));
		var key = (ECPrivateKeyParameters)gen.GenerateKeyPair().Private;
		byte[] der = PrivateKeyInfoFactory.CreatePrivateKeyInfo(key).GetEncoded();
		return (key, new ProtectedString(true, PrivateKeyPem.EncodePem(der, "PRIVATE KEY")));
	}

	[Fact]
	public void Sign_NullKey_Throws()
	{
		Assert.Throws<CryptographicException>(() => PasskeyKeys.Sign(null, Data));
	}

	[Fact]
	public void Sign_EmptyKey_Throws()
	{
		Assert.Throws<CryptographicException>(() => PasskeyKeys.Sign(ProtectedString.EmptyEx, Data));
	}

	[Fact]
	public void Sign_NotAKey_Throws()
	{
		Assert.Throws<CryptographicException>(() => PasskeyKeys.Sign(new ProtectedString(true, "not a key"), Data));
	}

	// Pins the layout the former PemWriter-based export produced, so stored keys stay byte-identical.
	[Theory]
	[InlineData(0)]
	[InlineData(1)]
	[InlineData(47)]
	[InlineData(48)]
	[InlineData(49)]
	[InlineData(1217)]
	public void EncodePem_MatchesFormerLayout_AndDecodesBack(int length)
	{
		byte[] der = Enumerable.Range(0, length).Select(i => (byte)(i * 7)).ToArray();

		byte[] pem = PrivateKeyPem.EncodePem(der, "PRIVATE KEY");

		var expected = new StringBuilder("-----BEGIN PRIVATE KEY-----\r\n");
		string b64 = Convert.ToBase64String(der);
		for (int i = 0; i < b64.Length; i += 64)
			expected.Append(b64.Substring(i, Math.Min(64, b64.Length - i))).Append("\r\n");
		expected.Append("-----END PRIVATE KEY-----\r\n");
		Assert.Equal(expected.ToString(), Encoding.ASCII.GetString(pem));
		Assert.Equal(der, PrivateKeyPem.DecodePem(pem, "PRIVATE KEY"));
	}

	[Theory]
	[InlineData("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n")]          // other label
	[InlineData("-----BEGIN PRIVATE KEY-----\nAAAA\n")]                                              // no end line
	[InlineData("-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END PRIVATE KEY-----")] // headers
	[InlineData("-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----")]                       // bad base64 length
	[InlineData("")]
	public void DecodePem_NotPlainPkcs8_ReturnsNull(string pem)
	{
		Assert.Null(PrivateKeyPem.DecodePem(Encoding.ASCII.GetBytes(pem), "PRIVATE KEY"));
	}

	private static AsymmetricKeyParameter ReadPem(string pem)
	{
		var obj = new PemReader(new StringReader(pem)).ReadObject();
		return obj is AsymmetricCipherKeyPair pair ? pair.Private : (AsymmetricKeyParameter)obj;
	}

	// Verifies against the COSE key the website gets, so this also checks its encoding.
	internal static bool Verify(PasskeyAlgorithm alg, byte[] coseKey, byte[] data, byte[] signature)
	{
		var map = CBORObject.DecodeFromBytes(coseKey);
		Assert.Equal((int)alg, map[CBORObject.FromObject(3)].AsInt32());
		byte[] Label(int label) => map[CBORObject.FromObject(label)].GetByteString();

		ISigner verifier;
		ICipherParameters key;
		switch (alg)
		{
			case PasskeyAlgorithm.ES256:
			case PasskeyAlgorithm.ES384:
			case PasskeyAlgorithm.ES512:
				var (curveName, digest) = alg switch
				{
					PasskeyAlgorithm.ES256 => ("P-256", (IDigest)new Sha256Digest()),
					PasskeyAlgorithm.ES384 => ("P-384", new Sha384Digest()),
					_ => ("P-521", new Sha512Digest()),
				};
				var curve = NistNamedCurves.GetByName(curveName);
				var point = curve.Curve.CreatePoint(new BigInteger(1, Label(-2)), new BigInteger(1, Label(-3)));
				key = new ECPublicKeyParameters(point, new ECDomainParameters(curve));
				verifier = new DsaDigestSigner(new ECDsaSigner(), digest);
				break;
			case PasskeyAlgorithm.EdDSA:
				key = new Ed25519PublicKeyParameters(Label(-2), 0);
				verifier = new Ed25519Signer();
				break;
			case PasskeyAlgorithm.RS256:
				key = new RsaKeyParameters(false, new BigInteger(1, Label(-1)), new BigInteger(1, Label(-2)));
				verifier = new RsaDigestSigner(new Sha256Digest());
				break;
			case PasskeyAlgorithm.MLDSA44:
			case PasskeyAlgorithm.MLDSA65:
			case PasskeyAlgorithm.MLDSA87:
				var parameters = MLDsaParametersFor(alg);
				key = MLDsaPublicKeyParameters.FromEncoding(parameters, Label(-1));
				verifier = new MLDsaSigner(parameters, true);
				break;
			default:
				throw new ArgumentOutOfRangeException(nameof(alg));
		}
		verifier.Init(false, key);
		verifier.BlockUpdate(data, 0, data.Length);
		return verifier.VerifySignature(signature);
	}

	private static MLDsaParameters MLDsaParametersFor(PasskeyAlgorithm alg) => alg switch
	{
		PasskeyAlgorithm.MLDSA44 => MLDsaParameters.ml_dsa_44,
		PasskeyAlgorithm.MLDSA65 => MLDsaParameters.ml_dsa_65,
		PasskeyAlgorithm.MLDSA87 => MLDsaParameters.ml_dsa_87,
		_ => throw new ArgumentOutOfRangeException(nameof(alg)),
	};

	// FIPS 204 table 2 sizes and the NIST OIDs (id-ml-dsa-44/65/87), written out independently of BouncyCastle.
	private static int MLDsaPublicKeyLength(PasskeyAlgorithm alg) =>
		alg switch { PasskeyAlgorithm.MLDSA44 => 1312, PasskeyAlgorithm.MLDSA65 => 1952, _ => 2592 };

	private static int MLDsaSignatureLength(PasskeyAlgorithm alg) =>
		alg switch { PasskeyAlgorithm.MLDSA44 => 2420, PasskeyAlgorithm.MLDSA65 => 3309, _ => 4627 };

	private static string MLDsaOid(PasskeyAlgorithm alg) =>
		alg switch { PasskeyAlgorithm.MLDSA44 => "2.16.840.1.101.3.4.3.17", PasskeyAlgorithm.MLDSA65 => "2.16.840.1.101.3.4.3.18", _ => "2.16.840.1.101.3.4.3.19" };
}
