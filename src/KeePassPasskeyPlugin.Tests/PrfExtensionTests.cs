// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Linq;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Passkey;
using PeterO.Cbor;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class PrfExtensionTests
{
	internal const string V1Output1 = "3c33e07d202c3b029cc21f1722767021bf27d595933b3d2b6a1b9d5dddc77fae";
	internal const string V1Output2 = "a62a8773b19cda90d7ed4ef72a80a804320dbd3997e2f663805ad1fd3293d50b";

	// The evalByCredential request Windows passed through on 2026-12-02.
	private const string CapturedEvalByCredential =
		"A163707266A1706576616C427943726564656E7469616CA158202D6768CE8C754803813DCFAA3231F74C7C9B013455732AE3D5B2A80BC2F53838A16566697273745820AC30C15B29209FF2941DF1E49568A4BE074541B496A344536D8BFEDEB6A4975F";
	private const string CapturedCredentialId = "2D6768CE8C754803813DCFAA3231F74C7C9B013455732AE3D5B2A80BC2F53838";

	internal static byte[] Hex(string hex)
	{
		var bytes = new byte[hex.Length / 2];
		for (int i = 0; i < bytes.Length; i++)
			bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
		return bytes;
	}

	internal static string ToHex(byte[] bytes) => string.Concat(bytes.Select(b => b.ToString("X2")));

	private static byte[] Bytes(int length, byte fill) => Enumerable.Repeat(fill, length).ToArray();

	private static byte[] Extensions(CBORObject prf) => CBORObject.NewOrderedMap().Add("prf", prf).EncodeToBytes();

	private static CBORObject SaltMap(object? first, object? second = null)
	{
		var map = CBORObject.NewOrderedMap();
		if (first != null) map.Add("first", first);
		if (second != null) map.Add("second", second);
		return map;
	}

	private static byte[] EvalExtensions(object? first, object? second = null) =>
		Extensions(CBORObject.NewOrderedMap().Add("eval", SaltMap(first, second)));

	public static TheoryData<string> NoPrfInputs => new()
	{
		ToHex(CBORObject.NewOrderedMap().Add("prf", CBORObject.NewMap()).Add("credProtect", 2).EncodeToBytes()),
		ToHex(CBORObject.NewOrderedMap().Add("credProtect", 2).EncodeToBytes()),
		"",
		"FFFF00",
		ToHex(CBORObject.NewArray().Add(1).EncodeToBytes()),
	};

	[Theory]
	[MemberData(nameof(NoPrfInputs))]
	public void ReadEval_WithoutPrfEval_ReturnsNullAndNoError(string hex)
	{
		var result = PrfExtension.ReadEval(Hex(hex), out string error);
		Assert.Null(result);
		Assert.Null(error);
	}

	[Fact]
	public void ReadEval_Null_ReturnsNullAndNoError()
	{
		Assert.Null(PrfExtension.ReadEval(null, out string error));
		Assert.Null(error);
	}

	[Fact]
	public void ReadEval_FirstOnly()
	{
		var first = Bytes(32, 1);
		var result = PrfExtension.ReadEval(EvalExtensions(first), out string error);
		Assert.NotNull(result);
		Assert.Null(error);
		Assert.True(result.Default.IsValid);
		Assert.Equal(first, result.Default.First);
		Assert.Null(result.Default.Second);
		Assert.Null(result.ByCredential);
	}

	[Fact]
	public void ReadEval_FirstAndSecond()
	{
		var result = PrfExtension.ReadEval(EvalExtensions(Bytes(32, 1), Bytes(32, 2)), out string error);
		Assert.Null(error);
		Assert.True(result.Default.IsValid);
		Assert.Equal(Bytes(32, 1), result.Default.First);
		Assert.Equal(Bytes(32, 2), result.Default.Second);
	}

	public static TheoryData<string, string> MalformedEvals => new()
	{
		{ ToHex(EvalExtensions(null, Bytes(32, 2))), "eval first missing" },
		{ ToHex(EvalExtensions(Bytes(31, 1))), "eval first is 31 bytes" },
		{ ToHex(EvalExtensions(Bytes(33, 1))), "eval first is 33 bytes" },
		{ ToHex(EvalExtensions(Bytes(32, 1), Bytes(31, 2))), "eval second is 31 bytes" },
		{ ToHex(EvalExtensions("not bytes")), "eval first is not a byte string" },
		{ ToHex(EvalExtensions(Bytes(32, 1), 5)), "eval second is not a byte string" },
		{ ToHex(Extensions(CBORObject.NewOrderedMap().Add("eval", 5))), "eval is not a map" },
		{ ToHex(Extensions(CBORObject.FromObject("x"))), "prf is not a map" },
	};

	[Theory]
	[MemberData(nameof(MalformedEvals))]
	public void ReadEval_MalformedEval_IsInvalidWithError(string hex, string expectedError)
	{
		var result = PrfExtension.ReadEval(Hex(hex), out string error);
		Assert.NotNull(result);
		Assert.False(result.Default.IsValid);
		Assert.Equal(expectedError, error);
	}

	[Fact]
	public void ReadEval_CapturedEvalByCredential()
	{
		var result = PrfExtension.ReadEval(Hex(CapturedEvalByCredential), out string error);
		Assert.Null(error);
		Assert.NotNull(result);
		Assert.Null(result.Default);
		var entry = Assert.Single(result.ByCredential);
		Assert.Equal(Base64Url.Encode(Hex(CapturedCredentialId)), entry.Key);
		Assert.True(entry.Value.IsValid);
		Assert.StartsWith("AC30C15B", ToHex(entry.Value.First));
		Assert.Null(entry.Value.Second);
	}

	private static CBORObject ByCredential(params (byte[] id, CBORObject salts)[] entries)
	{
		var map = CBORObject.NewOrderedMap();
		foreach (var (id, salts) in entries) map.Add(CBORObject.FromObject(id), salts);
		return map;
	}

	[Fact]
	public void ReadEval_TwoEntries()
	{
		var prf = CBORObject.NewOrderedMap().Add("evalByCredential", ByCredential(
			(Bytes(16, 0xA), SaltMap(Bytes(32, 1))),
			(Bytes(16, 0xB), SaltMap(Bytes(32, 2), Bytes(32, 3)))));
		var result = PrfExtension.ReadEval(Extensions(prf), out string error);
		Assert.Null(error);
		Assert.Equal(2, result.ByCredential.Count);
		Assert.Equal(Bytes(32, 1), result.ByCredential[Base64Url.Encode(Bytes(16, 0xA))].First);
		Assert.Equal(Bytes(32, 3), result.ByCredential[Base64Url.Encode(Bytes(16, 0xB))].Second);
	}

	[Fact]
	public void ReadEval_EvalAndEvalByCredential_BothKept()
	{
		var prf = CBORObject.NewOrderedMap()
			.Add("eval", SaltMap(Bytes(32, 1)))
			.Add("evalByCredential", ByCredential((Bytes(16, 0xA), SaltMap(Bytes(32, 2)))));
		var result = PrfExtension.ReadEval(Extensions(prf), out string error);
		Assert.Null(error);
		Assert.True(result.Default.IsValid);
		Assert.Equal(Bytes(32, 1), result.Default.First);
		Assert.Equal(Bytes(32, 2), result.ByCredential[Base64Url.Encode(Bytes(16, 0xA))].First);
	}

	[Fact]
	public void ReadEval_MalformedEntry_KeptAsInvalid_ValidEntryIntact()
	{
		var prf = CBORObject.NewOrderedMap().Add("evalByCredential", ByCredential(
			(Bytes(16, 0xA), SaltMap(Bytes(31, 1))),
			(Bytes(16, 0xB), SaltMap(Bytes(32, 2)))));
		var result = PrfExtension.ReadEval(Extensions(prf), out string error);
		Assert.Equal("evalByCredential entry first is 31 bytes", error);
		Assert.False(result.ByCredential[Base64Url.Encode(Bytes(16, 0xA))].IsValid);
		Assert.True(result.ByCredential[Base64Url.Encode(Bytes(16, 0xB))].IsValid);
	}

	public static TheoryData<string> MalformedByCredential => new()
	{
		ToHex(Extensions(CBORObject.NewOrderedMap().Add("eval", SaltMap(Bytes(32, 1))).Add("evalByCredential", 5))),
		ToHex(Extensions(CBORObject.NewOrderedMap().Add("evalByCredential", CBORObject.NewOrderedMap().Add("text-key", SaltMap(Bytes(32, 1)))))),
	};

	[Theory]
	[MemberData(nameof(MalformedByCredential))]
	public void ReadEval_MalformedEvalByCredential_WholeResultInvalid(string hex)
	{
		var result = PrfExtension.ReadEval(Hex(hex), out string error);
		Assert.NotNull(error);
		Assert.False(result.Default.IsValid);
		Assert.Null(result.ByCredential);
	}

	[Fact]
	public void BuildAssertionOutput_FirstOnly_ExactBytes()
	{
		var output = PrfExtension.BuildAssertionOutput(Hex(V1Output1), null);
		Assert.Equal("A163707266A167726573756C7473A16566697273745820" + V1Output1.ToUpperInvariant(), ToHex(output));
		Assert.Equal(0xA1, output[0]);
	}

	[Fact]
	public void BuildAssertionOutput_Both_ExactBytes()
	{
		var output = PrfExtension.BuildAssertionOutput(Hex(V1Output1), Hex(V1Output2));
		Assert.Equal(
			"A163707266A167726573756C7473A26566697273745820" + V1Output1.ToUpperInvariant()
				+ "667365636F6E645820" + V1Output2.ToUpperInvariant(),
			ToHex(output));
	}

	[Fact]
	public void BuildRegistrationOutput_ExactBytes()
	{
		Assert.Equal("A163707266A167656E61626C6564F5", ToHex(PrfExtension.BuildRegistrationOutput()));
	}

	private static byte[] EncoderResponse() => CBORObject.NewOrderedMap()
		.Add(1, "none")
		.Add(2, Bytes(37, 0x42))
		.Add(3, CBORObject.NewMap())
		.EncodeToBytes();

	[Fact]
	public void AppendUnsignedExtensionOutputs_AddsKey6AsMap_KeepsOtherBytes()
	{
		var input = EncoderResponse();
		var outputs = PrfExtension.BuildRegistrationOutput();
		var result = PrfExtension.AppendUnsignedExtensionOutputs(input, outputs);

		Assert.NotNull(result);
		Assert.Equal(0xA4, result[0]);
		Assert.Equal(input.Skip(1), result.Skip(1).Take(input.Length - 1));
		Assert.Equal(6, result[input.Length]);
		Assert.Equal(outputs, result.Skip(input.Length + 1));

		var decoded = CBORObject.DecodeFromBytes(result);
		Assert.Equal(4, decoded.Count);
		Assert.Equal(CBORType.Map, decoded[6].Type);
		Assert.True(decoded[6]["prf"]["enabled"].AsBoolean());
	}

	public static TheoryData<string> UnpatchableResponses => new()
	{
		ToHex(CBORObject.NewOrderedMap().Add(1, "none").Add(2, Bytes(37, 0x42)).Add(3, CBORObject.NewMap()).Add(6, CBORObject.NewMap()).EncodeToBytes()),
		ToHex(CBORObject.NewArray().Add(1).EncodeToBytes()),
		ToHex(CBORObject.NewOrderedMap().Add(1, "none").Add(3, CBORObject.NewMap()).EncodeToBytes()),
		"FFFF00",
	};

	[Theory]
	[MemberData(nameof(UnpatchableResponses))]
	public void AppendUnsignedExtensionOutputs_UnexpectedShape_ReturnsNull(string hex)
	{
		Assert.Null(PrfExtension.AppendUnsignedExtensionOutputs(Hex(hex), PrfExtension.BuildRegistrationOutput()));
	}

	[Fact]
	public void AppendUnsignedExtensionOutputs_OutputsNotAMap_ReturnsNull()
	{
		Assert.Null(PrfExtension.AppendUnsignedExtensionOutputs(EncoderResponse(), CBORObject.FromObject(Bytes(4, 1)).EncodeToBytes()));
	}
}
