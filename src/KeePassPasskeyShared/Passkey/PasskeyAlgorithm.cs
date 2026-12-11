// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
namespace KeePassPasskeyShared.Passkey;

// Values are the IANA COSE algorithm identifiers.
public enum PasskeyAlgorithm
{
	ES256 = -7,
	EdDSA = -8,
	RS256 = -257,
	ES384 = -35,
	ES512 = -36,
	MLDSA44 = -48,
	MLDSA65 = -49,
	MLDSA87 = -50,
}

public static class PasskeyAlgorithmExtensions
{
	public static string DisplayName(this PasskeyAlgorithm algorithm) => algorithm switch
	{
		PasskeyAlgorithm.MLDSA44 => "ML-DSA-44",
		PasskeyAlgorithm.MLDSA65 => "ML-DSA-65",
		PasskeyAlgorithm.MLDSA87 => "ML-DSA-87",
		_ => algorithm.ToString(),
	};
}
