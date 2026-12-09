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
