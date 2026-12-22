// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using System.Linq;
using KeePassPasskey.Ipc;
using KeePassPasskey.Passkey;
using KeePassPasskeyShared.Ipc;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class GetCredentialsFilterTests
{
	private static readonly List<PasskeyCredential> Stored = new()
	{
		new() { CredentialId = "AQ", RelyingParty = "Example.com" },
		new() { CredentialId = "Ag", RelyingParty = "example.com" },
		new() { CredentialId = "Aw", RelyingParty = "other.com" },
	};

	private static string[] Find(string? rpId, params string[] allowed)
		=> RequestHandler.BuildCredentialsResponse(
				new GetCredentialsRequest { RpId = rpId, AllowCredentials = allowed.ToList() }, Stored, nameDatabases: false)
			.Credentials.Select(c => c.CredentialId).ToArray();

	[Fact]
	public void NoAllowList_MatchesRpIdIgnoringCase_InStoredOrder()
		=> Assert.Equal(new[] { "AQ", "Ag" }, Find("example.com"));

	[Fact]
	public void NoRpId_ReturnsAll()
		=> Assert.Equal(new[] { "AQ", "Ag", "Aw" }, Find(null));

	[Fact]
	public void AllowList_ReturnsOnlyListedIdsOfTheRpId()
	{
		Assert.Equal(new[] { "AQ" }, Find("example.com", "AQ"));
		Assert.Equal(new[] { "AQ", "Ag" }, Find("example.com", "Aw", "Ag", "AQ"));
	}

	[Fact]
	public void AllowList_IsCaseSensitive()
		=> Assert.Empty(Find("example.com", "aq"));
}
