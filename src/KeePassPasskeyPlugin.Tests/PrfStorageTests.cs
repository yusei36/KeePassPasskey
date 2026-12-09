// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassLib;
using KeePassLib.Security;
using KeePassPasskey.Passkey;
using KeePassPasskey.Passkey.Prf;
using KeePassPasskey.Storage;
using KeePassPasskeyShared.Settings;
using Newtonsoft.Json;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class PrfStorageTests
{
	private const string FieldPrf = "KPEX_PASSKEY_PRF";

	private static PasskeyCredential NewCredential(ProtectedString? prfSecret) => new()
	{
		CredentialId = "Y3JlZA",
		RelyingParty = "example.com",
		PrfSecret = prfSecret,
	};

	[Fact]
	public void ApplyPasskeyFields_WritesProtectedSecret()
	{
		var secret = PrfSecret.Generate();
		var entry = new PwEntry(true, true);

		PasskeyEntryStorage.ApplyPasskeyFields(entry, NewCredential(secret));

		var stored = entry.Strings.Get(FieldPrf);
		Assert.True(stored.IsProtected);
		Assert.Equal(secret.ReadString(), stored.ReadString());
	}

	[Fact]
	public void ApplyPasskeyFields_UnprotectedSecret_IsProtectedOnEntry()
	{
		var entry = new PwEntry(true, true);

		PasskeyEntryStorage.ApplyPasskeyFields(entry, NewCredential(new ProtectedString(false, "abc")));

		Assert.True(entry.Strings.Get(FieldPrf).IsProtected);
	}

	[Fact]
	public void ApplyPasskeyFields_WithoutSecret_RemovesExistingField()
	{
		var entry = new PwEntry(true, true);
		entry.Strings.Set(FieldPrf, PrfSecret.Generate());

		PasskeyEntryStorage.ApplyPasskeyFields(entry, NewCredential(null));

		Assert.False(entry.Strings.Exists(FieldPrf));
	}

	[Fact]
	public void ExtractCredential_ReturnsEntryInstance()
	{
		var secret = PrfSecret.Generate();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(FieldPrf, secret);

		Assert.Same(secret, PasskeyEntryStorage.ExtractCredential(entry, null!).PrfSecret);
	}

	[Fact]
	public void ExtractCredential_NoField_LeavesSecretNull()
	{
		Assert.Null(PasskeyEntryStorage.ExtractCredential(new PwEntry(true, true), null!).PrfSecret);
	}

	// The path TransferPasskey takes.
	[Fact]
	public void ExtractThenApply_CarriesTheSameSecret()
	{
		var source = new PwEntry(true, true);
		PasskeyEntryStorage.ApplyPasskeyFields(source, NewCredential(PrfSecret.Generate()));
		var target = new PwEntry(true, true);

		PasskeyEntryStorage.ApplyPasskeyFields(target, PasskeyEntryStorage.ExtractCredential(source, null!));

		Assert.Equal(source.Strings.Get(FieldPrf).ReadString(), target.Strings.Get(FieldPrf).ReadString());
	}

	[Fact]
	public void RemovePasskeyFields_RemovesSecret()
	{
		var entry = new PwEntry(true, true);
		PasskeyEntryStorage.ApplyPasskeyFields(entry, NewCredential(PrfSecret.Generate()));

		PasskeyEntryStorage.RemovePasskeyFields(entry);

		Assert.False(entry.Strings.Exists(FieldPrf));
	}

	[Fact]
	public void Setting_DefaultsOn_AndRoundTrips()
	{
		Assert.True(new KeePassPasskeySettings().CreatePrfSecret);
		Assert.True(JsonConvert.DeserializeObject<KeePassPasskeySettings>("{}")!.CreatePrfSecret);

		var json = JsonConvert.SerializeObject(new KeePassPasskeySettings { CreatePrfSecret = false });
		Assert.False(JsonConvert.DeserializeObject<KeePassPasskeySettings>(json)!.CreatePrfSecret);
	}

	[Fact]
	public void Setting_Enforced()
	{
		Assert.False(SettingsStorage.ParseEnforced("{\"createPrfSecret\":false}").CreatePrfSecret);
		Assert.True(SettingsStorage.ParseEnforced("{\"checkForPluginUpdates\":false}").CreatePrfSecret);
	}
}
