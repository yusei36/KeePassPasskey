// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassLib.Security;
using KeePassPasskey.Passkey.Algorithms;
using KeePassPasskeyShared.Passkey;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;

namespace KeePassPasskey.Passkey;

internal static class PasskeyKeyHelper
{
	// Straight from the OS generator (RNGCryptoServiceProvider, safe to share between threads):
	// new SecureRandom() would be a SHA-256 PRNG seeded once and kept in memory for the life of KeePass.
	private static readonly SecureRandom Rng = new SecureRandom(new CryptoApiRandomGenerator());

	// The private key as PKCS#8 PEM for the entry, and the public key as the COSE key for the website.
	internal static (ProtectedString privateKey, byte[] coseKey) GenerateKeyPair(PasskeyAlgorithm alg)
	{
		var algorithm = SigningAlgorithms.Get(alg);
		var keyPair = algorithm.GenerateKeyPair(Rng);
		return (PrivateKeyPem.Export(algorithm.ToPrivateKeyInfo(keyPair.Private)), algorithm.BuildCoseKey(keyPair.Public));
	}

	internal static byte[] Sign(ProtectedString privateKey, byte[] dataToSign)
	{
		var key = PrivateKeyPem.Load(privateKey);
		return SigningAlgorithms.For(key).Sign(key, dataToSign, Rng);
	}
}
