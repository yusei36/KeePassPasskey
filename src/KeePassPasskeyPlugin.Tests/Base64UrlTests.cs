// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Linq;
using KeePassPasskeyShared;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class Base64UrlTests
{
	[Theory]
	[InlineData(new byte[0], "")]
	[InlineData(new byte[] { 0xFB }, "-w")]
	[InlineData(new byte[] { 0xFF, 0xEF }, "_-8")]
	[InlineData(new byte[] { 0xFB, 0xFF, 0xBF }, "-_-_")]
	public void Encode_UsesTheUrlAlphabetWithoutPadding(byte[] bytes, string expected)
	{
		Assert.Equal(expected, Base64Url.Encode(bytes));
		Assert.Equal(bytes, Base64Url.Decode(expected));
	}

	[Fact]
	public void Decode_ReversesEncodeForEveryLength()
	{
		for (int length = 0; length <= 64; length++)
		{
			byte[] bytes = Enumerable.Range(0, length).Select(i => (byte)(i * 37 + length)).ToArray();
			Assert.Equal(bytes, Base64Url.Decode(Base64Url.Encode(bytes)));
		}
	}

	[Theory]
	[InlineData("+w==")]
	[InlineData("-w==")]
	public void Decode_AcceptsStandardBase64AndPadding(string text)
		=> Assert.Equal(new byte[] { 0xFB }, Base64Url.Decode(text));

	[Theory]
	[InlineData("A")]
	[InlineData("not base64url!")]
	public void Decode_RejectsMalformedText(string text)
		=> Assert.Throws<FormatException>(() => Base64Url.Decode(text));
}
