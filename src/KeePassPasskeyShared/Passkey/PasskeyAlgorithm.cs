// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
namespace KeePassPasskeyShared.Passkey;

// Values are the IANA COSE algorithm identifiers.
public enum PasskeyAlgorithm
{
	ES256 = -7,
	EdDSA = -8,
	RS256 = -257,

	// FIPS 204 ML-DSA (pure, empty context), COSE key type AKP; draft-ietf-cose-dilithium.
	MLDSA44 = -48,
	MLDSA65 = -49,
	MLDSA87 = -50,
}
