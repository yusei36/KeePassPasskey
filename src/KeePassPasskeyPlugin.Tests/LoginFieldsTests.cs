// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePass.Util.Spr;
using KeePassLib;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;
using KeePassPasskey.Passkey;
using KeePassPasskey.Storage;
using KeePassPasskeyShared.Settings;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class LoginFieldsTests
{
	[Theory]
	[InlineData("alice@example.com", "alice@example.com")]
	[InlineData("alice {NOTES}", "alice NOTES")]
	[InlineData("{{NOTES}}", "NOTES")]
	[InlineData("alice %OS%", "alice OS")]
	[InlineData("%{OS}%", "OS")]
	[InlineData("%%OS%%", "OS")]
	[InlineData("alice 100%", "alice 100%")]
	[InlineData("alice\r\nnext\tlast\u0085", "alicenextlast")]
	[InlineData(null, "")]
	public void FillLoginFields_WritesTheUserNameWithoutPlaceholders(string? userName, string expected)
	{
		var entry = new PwEntry(true, true);

		PasskeyEntryStorage.FillLoginFields(entry, userName!, "https://example.com");

		Assert.Equal(expected, entry.Strings.ReadSafe(PwDefs.UserNameField));
	}

	[Theory]
	[InlineData("{NOTES}")]
	[InlineData("{REF:N@T:Other}")]
	[InlineData("{{NOTES}}")]
	[InlineData("%OS%")]
	[InlineData("%%OS%%")]
	public void FillLoginFields_LeavesNothingForKeePassToExpand(string userName)
	{
		var db = new PwDatabase();
		var key = new CompositeKey();
		key.AddUserKey(new KcpPassword("test"));
		db.New(new IOConnectionInfo(), key);

		var other = new PwEntry(true, true);
		other.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Other"));
		other.Strings.Set(PwDefs.NotesField, new ProtectedString(false, "other notes"));
		db.RootGroup.AddEntry(other, true);

		var entry = new PwEntry(true, true);
		entry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, "own notes"));
		db.RootGroup.AddEntry(entry, true);

		var context = new SprContext(entry, db, SprCompileFlags.All);
		Assert.NotEqual(userName, SprEngine.Compile(userName, context));

		PasskeyEntryStorage.FillLoginFields(entry, userName, "https://example.com");

		var stored = entry.Strings.ReadSafe(PwDefs.UserNameField);
		Assert.Equal(stored, SprEngine.Compile(stored, context));
		Assert.Equal(stored, SprEngine.Compile("{USERNAME}", context));
	}

	[Theory]
	[InlineData("Shop", "Shop (Passkey)")]
	[InlineData("100% Shop", "100% Shop (Passkey)")]
	[InlineData("Shop {NOTES} %OS%\n", "Shop NOTES OS (Passkey)")]
	public void BuildTitle_WritesTheWebsiteNameAsPlainText(string rpName, string expected)
	{
		var credential = new PasskeyCredential { RpName = rpName, RelyingParty = "example.com" };

		Assert.Equal(expected, PasskeyEntryStorage.BuildTitle(new KeePassPasskeySettings(), credential, new PwEntry(true, true), null!));
	}

	[Fact]
	public void FillLoginFields_KeepsUrlEncoding()
	{
		var entry = new PwEntry(true, true);

		PasskeyEntryStorage.FillLoginFields(entry, "alice", "https://example.com/a%20b%20c?q={NOTES}");

		Assert.Equal("https://example.com/a%20b%20c?q=NOTES", entry.Strings.ReadSafe(PwDefs.UrlField));
	}

	[Fact]
	public void FillLoginFields_KeepsWhatTheUserEntered()
	{
		var entry = new PwEntry(true, true);
		entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "{REF:U@T:Other}"));
		entry.Strings.Set(PwDefs.UrlField, new ProtectedString(false, "https://login.example.com"));

		PasskeyEntryStorage.FillLoginFields(entry, "alice", "https://example.com");

		Assert.Equal("{REF:U@T:Other}", entry.Strings.ReadSafe(PwDefs.UserNameField));
		Assert.Equal("https://login.example.com", entry.Strings.ReadSafe(PwDefs.UrlField));
	}

	[Fact]
	public void ApplyPasskeyFields_KeepsTheOriginalUserName()
	{
		var entry = new PwEntry(true, true);

		PasskeyEntryStorage.ApplyPasskeyFields(entry, new PasskeyCredential
		{
			CredentialId = "Y3JlZA",
			RelyingParty = "example.com",
			Username = "alice {100%}",
		});

		Assert.Equal("alice {100%}", PasskeyEntryStorage.ExtractCredential(entry, null!).Username);
	}
}
