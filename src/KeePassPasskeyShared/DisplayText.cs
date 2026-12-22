// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Linq;

namespace KeePassPasskeyShared;

public static class DisplayText
{
	// U+2028 and U+2029 are line breaks too, but not control characters.
	public static string SingleLine(string text) =>
		new string(text.Select(c => char.IsControl(c) || c == '\u2028' || c == '\u2029' ? ' ' : c).ToArray());
}
