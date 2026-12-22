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

	[Theory]
	[InlineData(null, "example.com")]
	[InlineData(" ", "example.com")]
	[InlineData("Example.com", "example.com")]
	[InlineData("example.com (Passkey)", "example.com (Passkey)")]
	[InlineData("eXample.com (Passkey)", "example.com (Passkey)")]
	[InlineData("Work", "example.com | Work")]
	[InlineData("example.company (Passkey)", "example.com | example.company (Passkey)")]
	[InlineData("Bank example.com", "example.com | Bank example.com")]
	[InlineData("a\nb", "example.com | a b")]
	public void WebsiteAndTitle_AlwaysStartsWithTheWebsite(string? title, string expected)
		=> Assert.Equal(expected, DisplayText.WebsiteAndTitle("example.com", title));
}
