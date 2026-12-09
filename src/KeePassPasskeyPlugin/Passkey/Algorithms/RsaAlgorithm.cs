// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassPasskeyShared.Passkey;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using PeterO.Cbor;

namespace KeePassPasskey.Passkey.Algorithms;

// RSASSA-PKCS1-v1_5 with SHA-256.
internal sealed class RsaAlgorithm : SigningAlgorithm
{
	private readonly int _keySizeBits;

	internal RsaAlgorithm(PasskeyAlgorithm id, int keySizeBits) : base(id) => _keySizeBits = keySizeBits;

	internal override AsymmetricCipherKeyPair GenerateKeyPair(SecureRandom rng)
	{
		var gen = new RsaKeyPairGenerator();
		gen.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(65537), rng, _keySizeBits, 80));
		return gen.GenerateKeyPair();
	}

	protected override void WriteCoseKey(CBORObject map, AsymmetricKeyParameter publicKey)
	{
		var rsaKey = (RsaKeyParameters)publicKey;
		map.Add(1, 3);                                      // kty: RSA
		map.Add(-1, rsaKey.Modulus.ToByteArrayUnsigned());  // n
		map.Add(-2, rsaKey.Exponent.ToByteArrayUnsigned()); // e
	}

	internal override PublicKeyComponents Describe(AsymmetricKeyParameter publicKey)
	{
		var rsaKey = (RsaKeyParameters)publicKey;
		return new PublicKeyComponents
		{
			PublicKey = publicKey,
			N = rsaKey.Modulus.ToByteArrayUnsigned(),
			E = rsaKey.Exponent.ToByteArrayUnsigned(),
		};
	}

	internal override PrivateKeyInfo ToPrivateKeyInfo(AsymmetricKeyParameter privateKey)
	{
		var rsaKey = (RsaPrivateCrtKeyParameters)privateKey;
		var rsaStruct = new RsaPrivateKeyStructure(
			rsaKey.Modulus, rsaKey.PublicExponent, rsaKey.Exponent,
			rsaKey.P, rsaKey.Q, rsaKey.DP, rsaKey.DQ, rsaKey.QInv);
		var algId = new AlgorithmIdentifier(PkcsObjectIdentifiers.RsaEncryption, DerNull.Instance);
		return new PrivateKeyInfo(algId, rsaStruct.ToAsn1Object());
	}

	internal override bool Owns(AsymmetricKeyParameter privateKey) => privateKey is RsaPrivateCrtKeyParameters;

	internal override byte[] Sign(AsymmetricKeyParameter privateKey, byte[] data, SecureRandom rng)
	{
		var signer = new RsaDigestSigner(new Sha256Digest());
		signer.Init(true, privateKey);
		signer.BlockUpdate(data, 0, data.Length);
		return signer.GenerateSignature();
	}
}
