// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Runtime.CompilerServices;
using KeePassLib.Security;
using KeePassPasskey.Passkey;
using KeePassPasskey.Passkey.Algorithms;
using KeePassPasskeyShared.Localization;

namespace KeePassPasskey.UI;

internal static class PasskeyAlgorithmLabel
{
	// Keyed by object identity and holds the key only weakly: it keeps no ProtectedString alive and stores
	// no key material, just the label. An entry disappears once its ProtectedString is garbage collected,
	// e.g. after the database is closed or locked, and a changed key is a new instance that gets read anew.
	private static readonly ConditionalWeakTable<ProtectedString, string> Labels = new ConditionalWeakTable<ProtectedString, string>();

	internal static string For(ProtectedString privateKey)
		=> privateKey == null || privateKey.IsEmpty ? Strings.KeePass_Algorithm_Unknown : Labels.GetValue(privateKey, Describe);

	internal static string Describe(ProtectedString privateKey)
	{
		try
		{
			var stored = StoredKeyAlgorithm.Read(privateKey);
			var algorithm = stored == null ? null : SigningAlgorithms.Find(stored);
			return algorithm?.DisplayName(stored) ?? Strings.KeePass_Algorithm_Unknown;
		}
		catch (Exception) { return Strings.KeePass_Algorithm_Unknown; }
	}
}
