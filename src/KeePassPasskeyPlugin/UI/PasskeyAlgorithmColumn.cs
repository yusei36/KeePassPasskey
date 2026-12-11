// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Runtime.CompilerServices;
using KeePass.UI;
using KeePassLib;
using KeePassLib.Security;
using KeePassPasskey.Passkey;
using KeePassPasskey.Passkey.Algorithms;
using KeePassPasskey.Storage;
using KeePassPasskeyShared.Localization;

namespace KeePassPasskey.UI;

internal sealed class PasskeyAlgorithmColumn : ColumnProvider
{
	// Not translated: KeePass stores the chosen columns by this name.
	internal const string ColumnName = "Passkey Algorithm";

	private static readonly string[] Names = { ColumnName };

	private readonly ConditionalWeakTable<ProtectedString, string> _labels = new ConditionalWeakTable<ProtectedString, string>();

	public override string[] ColumnNames => Names;

	public override string GetCellData(string strColumnName, PwEntry pe)
	{
		if (strColumnName != ColumnName || pe == null) return string.Empty;
		var privateKey = pe.Strings.Get(PasskeyEntryStorage.FieldPrivateKey);
		if (privateKey == null || privateKey.IsEmpty) return string.Empty;
		return _labels.GetValue(privateKey, AlgorithmName);
	}

	internal static string AlgorithmName(ProtectedString privateKey)
	{
		try
		{
			var stored = StoredKeyAlgorithm.Read(privateKey);
			var algorithm = stored == null ? null : SigningAlgorithms.Find(stored);
			return algorithm?.DisplayName(stored) ?? Strings.KeePass_AlgorithmColumn_Unknown;
		}
		catch (Exception) { return Strings.KeePass_AlgorithmColumn_Unknown; }
	}
}
