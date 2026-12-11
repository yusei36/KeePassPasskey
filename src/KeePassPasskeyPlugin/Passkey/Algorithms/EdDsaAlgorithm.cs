// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassLib.Utility;
using KeePassPasskeyShared.Passkey;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using PeterO.Cbor;

namespace KeePassPasskey.Passkey.Algorithms;

internal sealed class EdDsaAlgorithm : SigningAlgorithmBase
{
	internal EdDsaAlgorithm() : base(PasskeyAlgorithm.EdDSA) { }

	internal override AsymmetricCipherKeyPair GenerateKeyPair(SecureRandom rng)
	{
		var gen = new Ed25519KeyPairGenerator();
		gen.Init(new Ed25519KeyGenerationParameters(rng));
		return gen.GenerateKeyPair();
	}

	protected override void WriteCoseKey(CBORObject map, AsymmetricKeyParameter publicKey)
	{
		map.Add(1, 1);  // kty: OKP
		map.Add(-1, 6); // crv: Ed25519
		map.Add(-2, ((Ed25519PublicKeyParameters)publicKey).GetEncoded());
	}

	// PrivateKeyInfoFactory writes PKCS#8 v1 with the [1] public key; KeePassXC/Botan only accept v0 without it.
	internal override PrivateKeyInfo ToPrivateKeyInfo(AsymmetricKeyParameter privateKey)
	{
		byte[] raw = ((Ed25519PrivateKeyParameters)privateKey).GetEncoded();
		try { return new PrivateKeyInfo(new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519), new DerOctetString(raw)); }
		finally { MemUtil.ZeroByteArray(raw); }
	}

	internal override bool Matches(AsymmetricKeyParameter privateKey) => privateKey is Ed25519PrivateKeyParameters;

	internal override bool Matches(StoredKeyAlgorithm key) => EdECObjectIdentifiers.id_Ed25519.Equals(key.Oid);

	internal override byte[] Sign(AsymmetricKeyParameter privateKey, byte[] data, SecureRandom rng)
	{
		var signer = new Ed25519Signer();
		signer.Init(true, privateKey);
		signer.BlockUpdate(data, 0, data.Length);
		return signer.GenerateSignature();
	}
}
