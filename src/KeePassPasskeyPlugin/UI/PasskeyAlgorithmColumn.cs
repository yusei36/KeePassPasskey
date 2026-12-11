// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePass.UI;
using KeePassLib;
using KeePassPasskey.Storage;

namespace KeePassPasskey.UI;

internal sealed class PasskeyAlgorithmColumn : ColumnProvider
{
	// Not translated: KeePass stores the chosen columns by this name.
	internal const string ColumnName = "Passkey Algorithm";

	private static readonly string[] Names = { ColumnName };

	public override string[] ColumnNames => Names;

	public override string GetCellData(string strColumnName, PwEntry pe)
	{
		if (strColumnName != ColumnName || pe == null) return string.Empty;
		var privateKey = pe.Strings.Get(PasskeyEntryStorage.FieldPrivateKey);
		if (privateKey == null || privateKey.IsEmpty) return string.Empty;
		return PasskeyAlgorithmLabel.For(privateKey);
	}

	public override bool SupportsCellAction(string strColumnName) => strColumnName == ColumnName;

	public override void PerformCellAction(string strColumnName, PwEntry pe)
	{
		if (strColumnName == ColumnName)
			PasskeyDetailsForm.ShowFor(pe);
	}
}
