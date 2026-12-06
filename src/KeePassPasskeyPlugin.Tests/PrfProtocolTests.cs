// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using System.Linq;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Passkey;
using Newtonsoft.Json;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class PrfProtocolTests
{
	private static readonly string Salt1 = Base64Url.Encode(Enumerable.Repeat((byte)1, 32).ToArray());
	private static readonly string Salt2 = Base64Url.Encode(Enumerable.Repeat((byte)2, 32).ToArray());

	[Fact]
	public void GetAssertionRequest_PrfFields_RoundTrip()
	{
		var json = JsonConvert.SerializeObject(new GetAssertionRequest
		{
			ProtocolVersion = PipeConstants.ProtocolVersion,
			RpId = "example.com",
			ClientDataHash = "AA",
			PrfEval = new PrfSaltsDto { Salt1 = Salt1, Salt2 = Salt2 },
			PrfEvalByCredential = new Dictionary<string, PrfSaltsDto>
			{
				["cred-a"] = new PrfSaltsDto { Salt1 = Salt1 },
				["cred-b"] = new PrfSaltsDto { Invalid = true },
			},
		});
		var req = Assert.IsType<GetAssertionRequest>(JsonConvert.DeserializeObject<PipeRequestBase>(json));
		Assert.Equal(Salt1, req.PrfEval.Salt1);
		Assert.Equal(Salt2, req.PrfEval.Salt2);
		Assert.False(req.PrfEval.Invalid);
		Assert.Equal(Salt1, req.PrfEvalByCredential["cred-a"].Salt1);
		Assert.Null(req.PrfEvalByCredential["cred-a"].Salt2);
		Assert.True(req.PrfEvalByCredential["cred-b"].Invalid);
	}

	[Fact]
	public void GetAssertionRequest_WithoutPrf_OmitsFields()
	{
		var json = JsonConvert.SerializeObject(new GetAssertionRequest { RpId = "example.com", ClientDataHash = "AA" });
		Assert.DoesNotContain("prf", json);
		var req = Assert.IsType<GetAssertionRequest>(JsonConvert.DeserializeObject<PipeRequestBase>(json));
		Assert.Null(req.PrfEval);
		Assert.Null(req.PrfEvalByCredential);
	}

	[Fact]
	public void PrfSaltsDto_OmitsAbsentParts()
	{
		Assert.Equal($"{{\"salt1\":\"{Salt1}\"}}", JsonConvert.SerializeObject(new PrfSaltsDto { Salt1 = Salt1 }));
		Assert.Equal("{\"invalid\":true}", JsonConvert.SerializeObject(new PrfSaltsDto { Invalid = true }));
	}

	[Fact]
	public void MakeCredentialResponse_PrfEnabled_RoundTrips()
	{
		var json = JsonConvert.SerializeObject(new MakeCredentialResponse { CredentialId = "id", PrfEnabled = true });
		Assert.True(JsonConvert.DeserializeObject<MakeCredentialResponse>(json)!.PrfEnabled);
	}

	[Fact]
	public void MakeCredentialResponse_FromOlderPlugin_HasNoPrfEnabled()
	{
		var json = JsonConvert.SerializeObject(new MakeCredentialResponse { CredentialId = "id" });
		Assert.DoesNotContain("prfEnabled", json);
		Assert.Null(JsonConvert.DeserializeObject<MakeCredentialResponse>(json)!.PrfEnabled);
	}

	[Fact]
	public void GetAssertionResponse_PrfOutputs_RoundTrip()
	{
		var json = JsonConvert.SerializeObject(new GetAssertionResponse { CredentialId = "id", PrfOutput1 = Salt1, PrfOutput2 = Salt2 });
		var response = JsonConvert.DeserializeObject<GetAssertionResponse>(json)!;
		Assert.Equal(Salt1, response.PrfOutput1);
		Assert.Equal(Salt2, response.PrfOutput2);
	}

	[Fact]
	public void GetAssertionResponse_FromOlderPlugin_HasNoOutputs()
	{
		var json = JsonConvert.SerializeObject(new GetAssertionResponse { CredentialId = "id" });
		Assert.DoesNotContain("prfOutput", json);
		var response = JsonConvert.DeserializeObject<GetAssertionResponse>(json)!;
		Assert.Null(response.PrfOutput1);
		Assert.Null(response.PrfOutput2);
	}

	[Fact]
	public void PrfSaltsDto_ConvertsBothWays()
	{
		var salts = PrfSalts.Create(Base64Url.Decode(Salt1), Base64Url.Decode(Salt2));
		var back = PrfSaltsDto.From(salts).ToSalts();
		Assert.True(back.IsValid);
		Assert.Equal(salts.First, back.First);
		Assert.Equal(salts.Second, back.Second);

		Assert.True(PrfSaltsDto.From(PrfSalts.Invalid).Invalid);
		Assert.Null(PrfSaltsDto.From(null));
	}

	[Theory]
	[InlineData(null, null, true)]
	[InlineData("AAAA", null, false)]
	[InlineData("not*base64", null, false)]
	public void PrfSaltsDto_ToSalts_RejectsMalformed(string? salt1, string? salt2, bool invalidFlag)
	{
		var dto = new PrfSaltsDto { Salt1 = salt1, Salt2 = salt2, Invalid = invalidFlag };
		Assert.False(dto.ToSalts().IsValid);
	}

	[Fact]
	public void PrfSaltsDto_ToSalts_RejectsShortSecondSalt()
	{
		Assert.False(new PrfSaltsDto { Salt1 = Salt1, Salt2 = "AAAA" }.ToSalts().IsValid);
	}
}
