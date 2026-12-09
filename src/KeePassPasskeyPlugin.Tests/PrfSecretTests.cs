// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using KeePassLib.Security;
using KeePassPasskey.Passkey;
using KeePassPasskey.Passkey.Prf;
using KeePassPasskeyShared;
using Xunit;
using static KeePassPasskeyPlugin.Tests.PrfExtensionTests;

namespace KeePassPasskeyPlugin.Tests;

public class PrfSecretTests
{
	// W3C WebAuthn PRF test vectors.
	internal const string V1Secret = "437e065e723a98b2f08f39d8baf7c53ecb3c363c5e5104bdaaf5d5ca2e028154";
	internal const string V1Salt1 = "527413ebb48293772df30f031c5ac4650c7de14bf9498671ae163447b6a772b3";
	internal const string V1Salt2 = "d68ac03329a10ee5e0ec834492bb9a96a0e547baf563bf78ccbe8789b22e776b";
	private const string V1Input1 = "576562417574686e20505246207465737420766563746f727302";
	private const string V1Input2 = "576562417574686e20505246207465737420766563746f727303";

	// What a browser received from a live sign-in on 2026-10-24.
	private const string V2Output = "cg1GsKEvty0xAEtk1I00I1Be2Kf83L03CZ3PTi44nig";

	private static ProtectedString Secret(byte[] bytes, bool isProtected = true) =>
		new ProtectedString(isProtected, Base64Url.Encode(bytes));

	internal static byte[] PrfSalt(byte[] input)
	{
		var prefix = Encoding.ASCII.GetBytes("WebAuthn PRF\0");
		using var sha = SHA256.Create();
		return sha.ComputeHash(prefix.Concat(input).ToArray());
	}

	[Fact]
	public void VectorSalts_MatchTheirInputs()
	{
		Assert.Equal(Hex(V1Salt1), PrfSalt(Hex(V1Input1)));
		Assert.Equal(Hex(V1Salt2), PrfSalt(Hex(V1Input2)));
	}

	[Fact]
	public void TryEvaluate_V1_FirstSalt()
	{
		Assert.True(PrfSecret.TryEvaluate(Secret(Hex(V1Secret)), Hex(V1Salt1), null, out var out1, out var out2, out string error));
		Assert.Equal(Hex(V1Output1), out1);
		Assert.Null(out2);
		Assert.Null(error);
	}

	[Fact]
	public void TryEvaluate_V1_BothSalts()
	{
		Assert.True(PrfSecret.TryEvaluate(Secret(Hex(V1Secret)), Hex(V1Salt1), Hex(V1Salt2), out var out1, out var out2, out _));
		Assert.Equal(Hex(V1Output1), out1);
		Assert.Equal(Hex(V1Output2), out2);
	}

	[Fact]
	public void TryEvaluate_V2_LiveCapture()
	{
		var secret = new byte[] { 0xC0, 0xFF, 0xEE, 0x00 }.Concat(Enumerable.Range(1, 28).Select(i => (byte)i)).ToArray();
		var input = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
		var salt = PrfSalt(input);
		Assert.StartsWith("AC30C15B", ToHex(salt));

		Assert.True(PrfSecret.TryEvaluate(Secret(secret), salt, null, out var out1, out _, out _));
		Assert.Equal(V2Output, Base64Url.Encode(out1));
	}

	[Theory]
	[InlineData(true)]
	[InlineData(false)]
	public void TryEvaluate_AcceptsStandardBase64WithPadding(bool isProtected)
	{
		var standard = new ProtectedString(isProtected, Convert.ToBase64String(Hex(V1Secret)));
		Assert.EndsWith("=", standard.ReadString());
		Assert.True(PrfSecret.TryEvaluate(standard, Hex(V1Salt1), null, out var out1, out _, out _));
		Assert.Equal(Hex(V1Output1), out1);
	}

	[Fact]
	public void TryEvaluate_UnprotectedSecret_Works()
	{
		Assert.True(PrfSecret.TryEvaluate(Secret(Hex(V1Secret), isProtected: false), Hex(V1Salt1), null, out var out1, out _, out _));
		Assert.Equal(Hex(V1Output1), out1);
	}

	[Theory]
	[InlineData(31, "31 bytes instead of 32")]
	[InlineData(33, "33 bytes instead of 32")]
	public void TryEvaluate_WrongLength_Fails(int length, string expectedError)
	{
		Assert.False(PrfSecret.TryEvaluate(Secret(new byte[length]), Hex(V1Salt1), null, out var out1, out var out2, out string error));
		Assert.Null(out1);
		Assert.Null(out2);
		Assert.Equal(expectedError, error);
	}

	[Theory]
	[InlineData("")]
	[InlineData("not base64!")]
	[InlineData("A")]
	public void TryEvaluate_NotASecret_Fails(string text)
	{
		Assert.False(PrfSecret.TryEvaluate(new ProtectedString(true, text), Hex(V1Salt1), null, out var out1, out _, out string error));
		Assert.Null(out1);
		Assert.NotNull(error);
	}

	[Fact]
	public void TryEvaluate_NullSecret_Fails()
	{
		Assert.False(PrfSecret.TryEvaluate(null!, Hex(V1Salt1), null, out _, out _, out _));
	}

	[Fact]
	public void Generate_ProtectedBase64Url32Bytes()
	{
		var secret = PrfSecret.Generate();
		Assert.True(secret.IsProtected);
		var text = secret.ReadString();
		Assert.DoesNotContain("=", text);
		Assert.DoesNotContain("+", text);
		Assert.DoesNotContain("/", text);
		Assert.Equal(32, Base64Url.Decode(text).Length);
	}

	[Fact]
	public void Generate_DiffersEachTime_AndEvaluates()
	{
		var a = PrfSecret.Generate();
		var b = PrfSecret.Generate();
		Assert.NotEqual(a.ReadString(), b.ReadString());

		Assert.True(PrfSecret.TryEvaluate(a, Hex(V1Salt1), null, out var outA, out _, out _));
		Assert.True(PrfSecret.TryEvaluate(b, Hex(V1Salt1), null, out var outB, out _, out _));
		Assert.Equal(32, outA.Length);
		Assert.NotEqual(outA, outB);
	}

	[Fact]
	public void TryEvaluate_InteropFieldValue()
	{
		var fieldValue = Base64Url.Encode(Hex(V1Secret));
		Assert.Equal("Q34GXnI6mLLwjznYuvfFPss8NjxeUQS9qvXVyi4CgVQ", fieldValue);

		Assert.True(PrfSecret.TryEvaluate(new ProtectedString(true, fieldValue), Hex(V1Salt1), null, out var out1, out _, out _));
		Assert.Equal(Hex(V1Output1), out1);
	}
}
