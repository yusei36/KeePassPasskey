// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Linq;
using KeePassLib.Security;
using KeePassPasskey.Ipc;
using KeePassPasskey.Passkey;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Passkey;
using Xunit;
using static KeePassPasskeyPlugin.Tests.PrfExtensionTests;
using static KeePassPasskeyPlugin.Tests.PrfSecretTests;

namespace KeePassPasskeyPlugin.Tests;

public class PrfAssertionTests
{
	private const string RpId = "example.com";
	private static readonly byte[] ClientDataHash = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
	private static readonly string OtherCredentialId = Base64Url.Encode(new byte[] { 9, 9, 9 });

	private static readonly (ProtectedString key, PublicKeyComponents pub) Key = PasskeyKeyHelper.GenerateKeyPair(PasskeyAlgorithm.ES256);

	private static PasskeyCredential Credential(ProtectedString? prfSecret) => new()
	{
		CredentialId = Base64Url.Encode(new byte[] { 1, 2, 3 }),
		PrivateKey = Key.key,
		RelyingParty = RpId,
		UserHandle = "dXNlcg",
		Username = "user",
		PrfSecret = prfSecret,
	};

	private static ProtectedString V1 => new ProtectedString(true, Base64Url.Encode(Hex(V1Secret)));

	private static PrfSaltsDto Salts(string salt1Hex, string? salt2Hex = null) => new()
	{
		Salt1 = Base64Url.Encode(Hex(salt1Hex)),
		Salt2 = salt2Hex != null ? Base64Url.Encode(Hex(salt2Hex)) : null,
	};

	private static readonly string Unrelated = new string('a', 64);

	private static GetAssertionRequest Request(PrfSaltsDto? eval = null, Dictionary<string, PrfSaltsDto>? byCredential = null) => new()
	{
		RpId = RpId,
		ClientDataHash = Convert.ToBase64String(ClientDataHash),
		PrfEval = eval,
		PrfEvalByCredential = byCredential,
	};

	private static GetAssertionResponse Build(GetAssertionRequest req, PasskeyCredential credential)
	{
		var response = RequestHandler.BuildAssertionResponse(req, credential);
		AssertSignInDataUnchanged(response);
		return response;
	}

	// authenticatorData is the plain 37 bytes with ED clear whatever PRF does, and the signature covers it.
	private static void AssertSignInDataUnchanged(GetAssertionResponse response)
	{
		var authData = Convert.FromBase64String(response.AuthenticatorData);
		Assert.Equal(37, authData.Length);
		Assert.Equal(0, authData[32] & 0x80);
		Assert.Equal(AuthenticatorData.BuildForAuthentication(RpId, 0, true, true), authData);
		var signed = authData.Concat(ClientDataHash).ToArray();
		Assert.True(PasskeyKeyHelperTests.Verify(PasskeyAlgorithm.ES256, Key.pub, signed, Convert.FromBase64String(response.Signature)));
	}

	[Fact]
	public void NoSalts_NoOutputs()
	{
		var response = Build(Request(), Credential(V1));
		Assert.Null(response.PrfOutput1);
		Assert.Null(response.PrfOutput2);
	}

	[Fact]
	public void SaltsAndSecret_V1Outputs()
	{
		var response = Build(Request(Salts(V1Salt1, V1Salt2)), Credential(V1));
		Assert.Equal(Base64Url.Encode(Hex(V1Output1)), response.PrfOutput1);
		Assert.Equal(Base64Url.Encode(Hex(V1Output2)), response.PrfOutput2);
	}

	[Fact]
	public void OneSalt_OneOutput()
	{
		var response = Build(Request(Salts(V1Salt1)), Credential(V1));
		Assert.Equal(Base64Url.Encode(Hex(V1Output1)), response.PrfOutput1);
		Assert.Null(response.PrfOutput2);
	}

	[Fact]
	public void SaltsWithoutSecret_NoOutputs()
	{
		var response = Build(Request(Salts(V1Salt1)), Credential(null));
		Assert.Null(response.PrfOutput1);
		Assert.Equal("user", response.UserName);
	}

	[Fact]
	public void MalformedSecret_NoOutputs()
	{
		var response = Build(Request(Salts(V1Salt1)), Credential(new ProtectedString(true, Base64Url.Encode(new byte[31]))));
		Assert.Null(response.PrfOutput1);
	}

	[Fact]
	public void InvalidEval_NoOutputs()
	{
		var response = Build(Request(new PrfSaltsDto { Invalid = true }), Credential(V1));
		Assert.Null(response.PrfOutput1);
	}

	[Fact]
	public void EvalByCredential_ForThisCredential_WinsOverEval()
	{
		var credential = Credential(V1);
		var response = Build(Request(Salts(Unrelated), new() { [credential.CredentialId] = Salts(V1Salt1) }), credential);
		Assert.Equal(Base64Url.Encode(Hex(V1Output1)), response.PrfOutput1);
	}

	[Fact]
	public void EvalByCredential_OnlyForAnotherCredential_UsesEval()
	{
		var response = Build(Request(Salts(V1Salt1), new() { [OtherCredentialId] = Salts(Unrelated) }), Credential(V1));
		Assert.Equal(Base64Url.Encode(Hex(V1Output1)), response.PrfOutput1);
	}

	[Fact]
	public void EvalByCredential_OnlyForAnotherCredential_NoEval_NoOutputs()
	{
		var response = Build(Request(null, new() { [OtherCredentialId] = Salts(V1Salt1) }), Credential(V1));
		Assert.Null(response.PrfOutput1);
	}

	[Fact]
	public void InvalidEntryForThisCredential_NeverFallsBackToEval()
	{
		var credential = Credential(V1);
		var response = Build(Request(Salts(V1Salt1), new() { [credential.CredentialId] = new PrfSaltsDto { Invalid = true } }), credential);
		Assert.Null(response.PrfOutput1);
		Assert.Null(response.PrfOutput2);
	}
}
