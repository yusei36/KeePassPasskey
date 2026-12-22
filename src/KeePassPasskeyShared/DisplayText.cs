// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Linq;

namespace KeePassPasskeyShared;

public static class DisplayText
{
	// U+2028 and U+2029 are line breaks too, but not control characters.
	public static string SingleLine(string text) =>
		new string(text.Select(c => char.IsControl(c) || c == '\u2028' || c == '\u2029' ? ' ' : c).ToArray());

	public static string WebsiteAndTitle(string rpId, string title)
	{
		title = SingleLine(title ?? "").Trim();
		if (title.Length == 0 || string.Equals(title, rpId, StringComparison.OrdinalIgnoreCase)) return rpId;
		return title.StartsWith(rpId + " ", StringComparison.OrdinalIgnoreCase)
			? $"{rpId}{title.Substring(rpId.Length)}"
			: $"{rpId} | {title}";
	}
}
