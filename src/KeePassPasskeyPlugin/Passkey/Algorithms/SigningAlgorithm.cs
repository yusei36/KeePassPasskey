// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassPasskeyShared.Passkey;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using PeterO.Cbor;

namespace KeePassPasskey.Passkey.Algorithms;

internal abstract class SigningAlgorithm
{
	protected SigningAlgorithm(PasskeyAlgorithm id) => Id = id;

	internal PasskeyAlgorithm Id { get; }

	internal abstract AsymmetricCipherKeyPair GenerateKeyPair(SecureRandom rng);

	internal byte[] BuildCoseKey(AsymmetricKeyParameter publicKey)
	{
		var map = CBORObject.NewMap();
		map.Add(3, (int)Id);
		WriteCoseKey(map, publicKey);
		return map.EncodeToBytes(new CBOREncodeOptions("ctap2canonical=true"));
	}

	// kty and the key material; BuildCoseKey writes alg.
	protected abstract void WriteCoseKey(CBORObject map, AsymmetricKeyParameter publicKey);

	internal abstract PublicKeyComponents Describe(AsymmetricKeyParameter publicKey);

	internal abstract PrivateKeyInfo ToPrivateKeyInfo(AsymmetricKeyParameter privateKey);

	// Whether a private key loaded from an entry belongs to this algorithm.
	internal abstract bool Owns(AsymmetricKeyParameter privateKey);

	internal abstract byte[] Sign(AsymmetricKeyParameter privateKey, byte[] data, SecureRandom rng);
}
