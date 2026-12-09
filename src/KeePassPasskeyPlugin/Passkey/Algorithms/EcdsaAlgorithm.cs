// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using KeePassPasskeyShared.Passkey;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using PeterO.Cbor;

namespace KeePassPasskey.Passkey.Algorithms;

internal sealed class EcdsaAlgorithm : SigningAlgorithm
{
	private readonly X9ECParameters _curve;
	private readonly DerObjectIdentifier _curveOid;
	private readonly int _coseCurve;
	private readonly Func<IDigest> _createDigest;
	private readonly int _coordinateLength;

	internal EcdsaAlgorithm(PasskeyAlgorithm id, string nistCurveName, int coseCurve, Func<IDigest> createDigest) : base(id)
	{
		_curve = NistNamedCurves.GetByName(nistCurveName);
		_curveOid = NistNamedCurves.GetOid(nistCurveName);
		_coseCurve = coseCurve;
		_createDigest = createDigest;
		_coordinateLength = (_curve.Curve.FieldSize + 7) / 8;
	}

	internal override AsymmetricCipherKeyPair GenerateKeyPair(SecureRandom rng)
	{
		// Named-curve parameters, so the PKCS#8 AlgorithmIdentifier carries the curve OID like Botan/KeePassXC.
		var gen = new ECKeyPairGenerator();
		gen.Init(new ECKeyGenerationParameters(new ECNamedDomainParameters(_curveOid, _curve), rng));
		return gen.GenerateKeyPair();
	}

	protected override void WriteCoseKey(CBORObject map, AsymmetricKeyParameter publicKey)
	{
		var q = ((ECPublicKeyParameters)publicKey).Q.Normalize();
		map.Add(1, 2);              // kty: EC2
		map.Add(-1, _coseCurve);    // crv
		map.Add(-2, BigIntegers.AsUnsignedByteArray(_coordinateLength, q.AffineXCoord.ToBigInteger()));
		map.Add(-3, BigIntegers.AsUnsignedByteArray(_coordinateLength, q.AffineYCoord.ToBigInteger()));
	}

	internal override PublicKeyComponents Describe(AsymmetricKeyParameter publicKey)
	{
		var q = ((ECPublicKeyParameters)publicKey).Q.Normalize();
		return new PublicKeyComponents
		{
			PublicKey = publicKey,
			X = BigIntegers.AsUnsignedByteArray(_coordinateLength, q.AffineXCoord.ToBigInteger()),
			Y = BigIntegers.AsUnsignedByteArray(_coordinateLength, q.AffineYCoord.ToBigInteger()),
		};
	}

	internal override PrivateKeyInfo ToPrivateKeyInfo(AsymmetricKeyParameter privateKey)
	{
		var ecKey = (ECPrivateKeyParameters)privateKey;
		var q = ecKey.Parameters.G.Multiply(ecKey.D).Normalize();
		var ecStruct = new ECPrivateKeyStructure(
			ecKey.Parameters.N.BitLength,
			ecKey.D,
			new DerBitString(q.GetEncoded(false)), // uncompressed public key [1]
			null);                                  // no [0]: the curve OID is in the AlgorithmIdentifier
		var algId = new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey, _curveOid);
		return new PrivateKeyInfo(algId, ecStruct.ToAsn1Object());
	}

	internal override bool Owns(AsymmetricKeyParameter privateKey)
		=> privateKey is ECPrivateKeyParameters ecKey && ecKey.Parameters.Curve.Equals(_curve.Curve);

	internal override byte[] Sign(AsymmetricKeyParameter privateKey, byte[] data, SecureRandom rng)
	{
		// RFC 6979 deterministic ECDSA, DER output
		var signer = new DsaDigestSigner(new ECDsaSigner(new HMacDsaKCalculator(_createDigest())), _createDigest());
		signer.Init(true, privateKey);
		signer.BlockUpdate(data, 0, data.Length);
		return signer.GenerateSignature();
	}
}
