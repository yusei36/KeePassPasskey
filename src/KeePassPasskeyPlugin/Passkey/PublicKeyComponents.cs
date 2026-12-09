// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using Org.BouncyCastle.Crypto;

namespace KeePassPasskey.Passkey;

internal sealed class PublicKeyComponents
{
	internal AsymmetricKeyParameter PublicKey { get; set; }

	// ES256 (P-256)
	internal byte[] X { get; set; }
	internal byte[] Y { get; set; }

	// EdDSA (Ed25519)
	internal byte[] EdPublicKey { get; set; }

	// RS256 (RSA-2048)
	internal byte[] N { get; set; }
	internal byte[] E { get; set; }

	// ML-DSA-44/65/87: the FIPS 204 encoded public key (1312/1952/2592 bytes)
	internal byte[] MLDsaPublicKey { get; set; }
}
