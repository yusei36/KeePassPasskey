// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using System.Linq;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Ipc;
using Newtonsoft.Json;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class LogRedactionTests
{
	private static readonly string Salt = Base64Url.Encode(Enumerable.Repeat((byte)7, 32).ToArray());
	private static readonly byte[] CredentialIdBytes = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
	private static readonly string CredentialId = Base64Url.Encode(CredentialIdBytes);

	[Theory]
	[InlineData(true)]
	[InlineData(false)]
	public void Json_NeverLogsSecrets(bool full)
	{
		var request = new GetAssertionRequest
		{
			RpId = "example.com",
			ClientDataHash = Salt,
			PrfEval = new PrfSaltsDto { Salt1 = Salt, Salt2 = Salt },
			PrfEvalByCredential = new Dictionary<string, PrfSaltsDto> { [CredentialId] = new PrfSaltsDto { Salt1 = Salt } },
		};
		var response = new GetAssertionResponse { CredentialId = CredentialId, Signature = Salt, PrfOutput1 = Salt, PrfOutput2 = Salt };

		foreach (string json in new[] { JsonConvert.SerializeObject(request), JsonConvert.SerializeObject(response) })
			Assert.DoesNotContain(Salt, LogRedaction.Json(json, full));
	}

	[Fact]
	public void Json_Release_LogsIdsAsTheirHash()
	{
		var request = new GetAssertionRequest
		{
			AllowCredentials = new List<string> { CredentialId },
			PrfEvalByCredential = new Dictionary<string, PrfSaltsDto> { [CredentialId] = new PrfSaltsDto { Salt1 = Salt } },
		};

		string logged = LogRedaction.Json(JsonConvert.SerializeObject(request), full: false);

		string hash = LogRedaction.Id(CredentialId, full: false);
		Assert.DoesNotContain(CredentialId, logged);
		Assert.Contains($"\"allowCredentials\":[\"{hash}\"]", logged);
		Assert.Contains($"\"prfEvalByCredential\":{{\"{hash}\":", logged);
	}

	[Fact]
	public void Json_Release_LogsPersonalDataAsItsLength()
	{
		var response = new GetDatabasesResponse { Databases = new List<DatabaseInfo> { new DatabaseInfo { Id = "ABC", Name = "Private vault" } } };

		string logged = LogRedaction.Json(JsonConvert.SerializeObject(response), full: false);

		Assert.DoesNotContain("Private vault", logged);
		Assert.Contains("<redacted,len=13>", logged);
	}

	[Fact]
	public void Json_Debug_LogsIdsAndPersonalDataInFull()
	{
		var response = new GetAssertionResponse { CredentialId = CredentialId, UserName = "user@example.com" };

		string logged = LogRedaction.Json(JsonConvert.SerializeObject(response), full: true);

		Assert.Contains($"\"credentialId\":\"{CredentialId}\"", logged);
		Assert.Contains("\"userName\":\"user@example.com\"", logged);
	}

	[Theory]
	[InlineData(true)]
	[InlineData(false)]
	public void Json_KeepsFieldsThatDescribeTheRequest(bool full)
	{
		var request = new GetAssertionRequest { RpId = "example.com", ProtocolVersion = 3 };

		string logged = LogRedaction.Json(JsonConvert.SerializeObject(request), full);

		Assert.Contains("\"rpId\":\"example.com\"", logged);
		Assert.Contains("\"type\":\"get_assertion\"", logged);
		Assert.Contains("\"protocolVersion\":3", logged);
	}

	[Fact]
	public void Json_UnreadableMessage_LogsOnlyItsLength()
	{
		Assert.Equal("<unreadable,len=14>", LogRedaction.Json("{\"prfOutput1\":"));
	}

	[Fact]
	public void Id_IsTheSameForBytesAndTheirPipeEncoding()
	{
		Assert.Equal(LogRedaction.Id(CredentialId), LogRedaction.Id(CredentialIdBytes));
	}

	[Theory]
	[InlineData(null, "<null>")]
	[InlineData("", "<empty>")]
	[InlineData("user@example.com", "<redacted,len=16>")]
	public void Text_Release_LogsOnlyTheLength(string? value, string expected)
	{
		Assert.Equal(expected, LogRedaction.Text(value!, full: false));
	}

	[Fact]
	public void Id_Release_IsAShortHash()
	{
		string logged = LogRedaction.Id(CredentialId, full: false);

		Assert.Matches("^#[0-9a-f]{8}$", logged);
	}
}
