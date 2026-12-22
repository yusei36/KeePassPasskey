// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Linq;
using KeePassPasskeyShared.Ipc;

namespace KeePassPasskeyShared.Passkey;

public static class PasskeyListNames
{
	/// <summary>
	/// The user name to list each passkey under, by credential id. Windows' passkey selection shows
	/// only the user name, so the entry title goes into it where the user name alone doesn't tell
	/// passkeys of one website apart or is empty.
	/// </summary>
	public static Dictionary<string, string> Build(IEnumerable<CredentialInfo> credentials)
	{
		var names = new Dictionary<string, string>(StringComparer.Ordinal);
		var unique = credentials
			.Where(c => !string.IsNullOrEmpty(c.CredentialId))
			.GroupBy(c => c.CredentialId, StringComparer.Ordinal)
			.Select(g => g.First());

		foreach (var sameName in unique.GroupBy(c => (c.RpId ?? "").ToUpperInvariant() + "\n" + UserName(c).ToUpperInvariant()))
		{
			bool titlesDiffer = sameName.Select(Title).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1;
			foreach (var c in sameName)
				names[c.CredentialId] = NameFor(UserName(c), Title(c), titlesDiffer);
		}
		return names;
	}

	private static string NameFor(string userName, string title, bool addTitle)
	{
		if (title.Length == 0) return userName;
		if (userName.Length == 0) return title;
		return addTitle ? $"{userName} | {title}" : userName;
	}

	private static string UserName(CredentialInfo c) => DisplayText.SingleLine(c.UserName ?? "").Trim();

	private static string Title(CredentialInfo c) => DisplayText.SingleLine(c.Title ?? "").Trim();
}
