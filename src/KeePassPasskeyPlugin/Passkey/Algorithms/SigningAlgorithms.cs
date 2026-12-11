// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Linq;
using System.Security.Cryptography;
using KeePassPasskeyShared.Passkey;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;

namespace KeePassPasskey.Passkey.Algorithms;

internal static class SigningAlgorithms
{
	private static readonly SigningAlgorithmBase[] All =
	{
		new EcdsaAlgorithm(PasskeyAlgorithm.ES256, "P-256", coseCurve: 1, () => new Sha256Digest()),
		new EdDsaAlgorithm(),
		new RsaAlgorithm(PasskeyAlgorithm.RS256, keySizeBits: 3072),
		new EcdsaAlgorithm(PasskeyAlgorithm.ES384, "P-384", coseCurve: 2, () => new Sha384Digest()),
		new EcdsaAlgorithm(PasskeyAlgorithm.ES512, "P-521", coseCurve: 3, () => new Sha512Digest()),
		new MLDsaAlgorithm(PasskeyAlgorithm.MLDSA44, MLDsaParameters.ml_dsa_44, NistObjectIdentifiers.id_ml_dsa_44),
		new MLDsaAlgorithm(PasskeyAlgorithm.MLDSA65, MLDsaParameters.ml_dsa_65, NistObjectIdentifiers.id_ml_dsa_65),
		new MLDsaAlgorithm(PasskeyAlgorithm.MLDSA87, MLDsaParameters.ml_dsa_87, NistObjectIdentifiers.id_ml_dsa_87),
	};

	internal static SigningAlgorithmBase Get(PasskeyAlgorithm id)
		=> All.FirstOrDefault(a => a.Id == id) ?? throw new ArgumentOutOfRangeException(nameof(id), id, null);

	internal static SigningAlgorithmBase Get(AsymmetricKeyParameter privateKey)
		=> All.FirstOrDefault(a => a.Matches(privateKey))
			?? throw new CryptographicException($"Unsupported private key type: {privateKey.GetType().Name}");

	internal static SigningAlgorithmBase Find(StoredKeyAlgorithm key) => All.FirstOrDefault(a => a.Matches(key));
}
