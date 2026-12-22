// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassPasskeyShared;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class DisplayTextTests
{
	[Theory]
	[InlineData("", "")]
	[InlineData("Zoë 漢字 100%", "Zoë 漢字 100%")]
	[InlineData("a\nb\tc", "a b c")]
	[InlineData("a\u0085b\u2028c\u2029d", "a b c d")]
	public void SingleLine_ReplacesLineBreaksAndControlCharacters(string text, string expected)
		=> Assert.Equal(expected, DisplayText.SingleLine(text));
}
