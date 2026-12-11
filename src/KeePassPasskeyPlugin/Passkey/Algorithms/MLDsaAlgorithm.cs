// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using KeePassPasskeyShared.Passkey;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using PeterO.Cbor;

namespace KeePassPasskey.Passkey.Algorithms;

// FIPS 204 ML-DSA, the pure parameter sets: COSE defines no identifiers for HashML-DSA.
internal sealed class MLDsaAlgorithm : SigningAlgorithmBase
{
	private readonly MLDsaParameters _parameters;
	private readonly DerObjectIdentifier _oid;

	internal MLDsaAlgorithm(PasskeyAlgorithm id, MLDsaParameters parameters, DerObjectIdentifier oid) : base(id)
	{
		_parameters = parameters;
		_oid = oid;
	}

	internal override AsymmetricCipherKeyPair GenerateKeyPair(SecureRandom rng)
	{
		var gen = new MLDsaKeyPairGenerator();
		gen.Init(new MLDsaKeyGenerationParameters(rng, _parameters));
		return gen.GenerateKeyPair();
	}

	protected override void WriteCoseKey(CBORObject map, AsymmetricKeyParameter publicKey)
	{
		map.Add(1, 7); // kty: AKP
		map.Add(-1, ((MLDsaPublicKeyParameters)publicKey).GetEncoded());
	}

	// RFC 9881 seed-only form ([0] 32-byte seed), the form that RFC recommends. Loading accepts the
	// expanded and both-forms encodings too.
	internal override PrivateKeyInfo ToPrivateKeyInfo(AsymmetricKeyParameter privateKey)
		=> PrivateKeyInfoFactory.CreatePrivateKeyInfo(
			((MLDsaPrivateKeyParameters)privateKey).WithPreferredFormat(MLDsaPrivateKeyParameters.Format.SeedOnly));

	// HashML-DSA keys of the same parameter set belong here too, so Sign can refuse them by name.
	internal override bool Matches(AsymmetricKeyParameter privateKey)
		=> privateKey is MLDsaPrivateKeyParameters mlKey && mlKey.Parameters.ParameterSet == _parameters.ParameterSet;

	internal override bool Matches(StoredKeyAlgorithm key) => _oid.Equals(key.Oid);

	internal override byte[] Sign(AsymmetricKeyParameter privateKey, byte[] data, SecureRandom rng)
	{
		var mlKey = (MLDsaPrivateKeyParameters)privateKey;
		// FIPS 204 advises against signing pure ML-DSA with a key meant for HashML-DSA.
		if (mlKey.Parameters.IsPreHash)
			throw new CryptographicException(
				$"HashML-DSA keys ({mlKey.Parameters.Name}) cannot sign passkeys: COSE defines only pure ML-DSA");

		// Pure ML-DSA with an empty context, as COSE requires; hedged (fresh randomness), the FIPS 204 default.
		var signer = new MLDsaSigner(_parameters, false);
		signer.Init(true, new ParametersWithRandom(mlKey, rng));
		signer.BlockUpdate(data, 0, data.Length);
		return signer.GenerateSignature();
	}
}
