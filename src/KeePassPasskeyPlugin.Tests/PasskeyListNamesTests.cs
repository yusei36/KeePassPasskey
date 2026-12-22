// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Linq;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Passkey;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class PasskeyListNamesTests
{
	private static CredentialInfo Passkey(string id, string? userName, string? title, string rpId = "example.com")
		=> new() { CredentialId = id, RpId = rpId, UserName = userName, Title = title };

	private static string[] Names(params CredentialInfo[] credentials)
		=> PasskeyListNames.Build(credentials).OrderBy(n => n.Key).Select(n => n.Value).ToArray();

	[Fact]
	public void DifferentUserNames_StayAsTheyAre()
		=> Assert.Equal(new[] { "alice", "bob" }, Names(Passkey("1", "alice", "Work"), Passkey("2", "bob", "Private")));

	[Fact]
	public void SameUserNameOnOneWebsite_GetsTheTitle()
		=> Assert.Equal(new[] { "bob | Work", "Bob | Private" }, Names(Passkey("1", "bob", "Work"), Passkey("2", "Bob", "Private")));

	[Fact]
	public void SameUserNameOnDifferentWebsites_StaysAsItIs()
		=> Assert.Equal(new[] { "bob", "bob" }, Names(Passkey("1", "bob", "Work"), Passkey("2", "bob", "Private", "example.org")));

	[Fact]
	public void SameUserNameAndTitle_StaysAsItIs()
		=> Assert.Equal(new[] { "bob", "bob" }, Names(Passkey("1", "bob", "Work"), Passkey("2", "bob", "work")));

	[Fact]
	public void OnePasskeyInTwoEntries_IsNotAmbiguous()
		=> Assert.Equal(new[] { "bob" }, Names(Passkey("1", "bob", "Work"), Passkey("1", "bob", "Copy")));

	[Fact]
	public void NoUserName_ShowsTheTitle()
		=> Assert.Equal(new[] { "Work", "Private", "" }, Names(Passkey("1", "", "Work"), Passkey("2", null, "Private"), Passkey("3", "", "")));

	[Fact]
	public void TitleOfAPasskeyWithoutUserName_CountsAsItsName()
		=> Assert.Equal(new[] { "bob", "bob | Work" }, Names(Passkey("1", "", "bob"), Passkey("2", "bob", "Work")));

	[Fact]
	public void NoTitle_KeepsTheUserName()
		=> Assert.Equal(new[] { "bob", "bob | Work" }, Names(Passkey("1", "bob", null), Passkey("2", "bob", "Work")));

	[Fact]
	public void LineBreaks_BecomeSpaces()
		=> Assert.Equal(new[] { "a b", "c d" }, Names(Passkey("1", "", "a\nb"), Passkey("2", "c\td", "Work")));

	[Theory]
	[InlineData("bob", "Work", "bob | Work")]
	[InlineData("bob", "", "bob")]
	[InlineData("bob", "Bob", "bob")]
	[InlineData("", "Work", "Work")]
	[InlineData(null, null, "example.com")]
	[InlineData("b\nob", "Wo\trk", "b ob | Wo rk")]
	public void SinglePasskeyName_ShowsUserNameAndTitle(string? userName, string? title, string expected)
		=> Assert.Equal(expected, PasskeyListNames.SinglePasskeyName(Passkey("1", userName, title)));
}
