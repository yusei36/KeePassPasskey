// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.Serialization;

namespace KeePassPasskeyShared.Passkey;

// Values are the IANA COSE algorithm identifiers.
public enum PasskeyAlgorithm
{
	ES256 = -7,
	EdDSA = -8,
	RS256 = -257,

	// FIPS 204 ML-DSA (pure, empty context), COSE key type AKP; draft-ietf-cose-dilithium.
	// EnumMember keeps the standard hyphenated name in the settings JSON.
	[EnumMember(Value = "ML-DSA-44")] MLDSA44 = -48,
	[EnumMember(Value = "ML-DSA-65")] MLDSA65 = -49,
	[EnumMember(Value = "ML-DSA-87")] MLDSA87 = -50,
}
