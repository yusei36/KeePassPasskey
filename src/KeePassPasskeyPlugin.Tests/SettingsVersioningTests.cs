// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using KeePassPasskey.Storage;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Passkey;
using KeePassPasskeyShared.Settings;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class SettingsTolerantReadingTests
{
	[Fact]
	public void UnknownEnumName_KeepsDefault_OtherKeysRead()
	{
		const string json = "{\"registrationVerification\":\"Passkey\",\"newEntryGroupMode\":\"Nowhere\",\"createPrfSecret\":false}";
		foreach (var settings in new[] { SettingsStorage.ParseStored(json), SettingsStorage.ParseEnforced(json) })
		{
			Assert.Equal(UserVerificationMode.Both, settings.RegistrationVerification);
			Assert.Equal(PasskeyEntryGroupMode.PasskeysGroup, settings.NewEntryGroupMode);
			Assert.False(settings.CreatePrfSecret);
		}
	}

	// Every enum setting, so a new one can't miss the tolerance.
	[Fact]
	public void EveryEnumSetting_ToleratesUnknownValues()
	{
		var defaults = new KeePassPasskeySettings();
		var enumProperties = typeof(KeePassPasskeySettings).GetProperties()
			.Where(p => p.PropertyType.IsEnum && p.GetCustomAttribute<JsonPropertyAttribute>() != null).ToList();
		Assert.NotEmpty(enumProperties);
		foreach (var property in enumProperties)
		{
			string name = property.GetCustomAttribute<JsonPropertyAttribute>()!.PropertyName!;
			foreach (string value in new[] { "\"NoSuchValue\"", "99", "\"99\"" })
			{
				string json = $"{{\"{name}\":{value}}}";
				Assert.Equal(property.GetValue(defaults), property.GetValue(SettingsStorage.ParseStored(json)));
				Assert.Equal(property.GetValue(defaults), property.GetValue(SettingsStorage.ParseEnforced(json)));
			}
		}
	}

	// 4 would be a flag without WindowsHello or Notification, which acts like None.
	[Theory]
	[InlineData("4")]
	[InlineData("5")]
	[InlineData("\"4\"")]
	[InlineData("\"5\"")]
	public void UndefinedVerificationFlags_FallBackToDefault(string value)
	{
		string json = $"{{\"signInVerification\":{value},\"registrationVerification\":{value},\"createPrfSecret\":false}}";
		foreach (var settings in new[] { SettingsStorage.ParseStored(json), SettingsStorage.ParseEnforced(json) })
		{
			Assert.Equal(UserVerificationMode.Both, settings.SignInVerification);
			Assert.Equal(UserVerificationMode.Both, settings.RegistrationVerification);
			Assert.False(settings.CreatePrfSecret);
		}
	}

	// The enforced example in docs/corporate-deployment.md writes the verification modes as integers.
	[Theory]
	[InlineData("1", "0")]
	[InlineData("\"1\"", "\"0\"")]
	public void DefinedIntegers_AreRead(string registration, string signIn)
	{
		string json = $"{{\"registrationVerification\":{registration},\"signInVerification\":{signIn},\"excludeCredentialCheckMode\":0}}";
		foreach (var settings in new[] { SettingsStorage.ParseStored(json), SettingsStorage.ParseEnforced(json) })
		{
			Assert.Equal(UserVerificationMode.WindowsHello, settings.RegistrationVerification);
			Assert.Equal(UserVerificationMode.None, settings.SignInVerification);
			Assert.Equal(ExcludeCredentialCheckMode.None, settings.ExcludeCredentialCheckMode);
		}
	}

	[Fact]
	public void WrongType_KeepsDefault_OtherKeysRead()
	{
		var settings = SettingsStorage.ParseStored("{\"showErrorNotifications\":\"yes\",\"addPasskeyTag\":false,\"notificationVerificationTimeoutMilliseconds\":\"long\"}");
		Assert.True(settings.ShowErrorNotifications);
		Assert.False(settings.AddPasskeyTag);
		Assert.Equal(60_000, settings.NotificationVerificationTimeoutMilliseconds);
	}

	[Fact]
	public void FlagsWithUnknownToken_FallsBackToWholeDefault()
	{
		var settings = SettingsStorage.ParseStored("{\"signInVerification\":\"WindowsHello, Passkey\"}");
		Assert.Equal(UserVerificationMode.Both, settings.SignInVerification);
	}

	[Fact]
	public void UnknownAlgorithmName_IsDropped()
	{
		var settings = SettingsStorage.ParseStored(
			"{\"algorithmPreferences\":[{\"algorithm\":\"ES999\",\"enabled\":true},{\"algorithm\":\"ES256\",\"enabled\":true},{\"algorithm\":-37,\"enabled\":false}]}");
		Assert.Equal(3, settings.AlgorithmPreferences.Count);
		Assert.Equal(new[] { PasskeyAlgorithm.ES256 }, AlgorithmPreference.Sanitize(settings.AlgorithmPreferences).Select(p => p.Algorithm));
	}

	// Truncated JSON must not load as a partial object with the keys read so far.
	[Theory]
	[InlineData("{\"addPasskeyTag\":false,\"createPrfSecret\":fal")]
	[InlineData("not json")]
	[InlineData("[1,2]")]
	public void UnreadableStoredJson_LoadsAsDefaults(string json)
	{
		Assert.Equal(new KeePassPasskeySettings(), SettingsStorage.ParseStored(json));
		Assert.Equal(new KeePassPasskeySettings { AllowAaguidSpoofing = false }, SettingsStorage.ParseEnforced(json));
	}

	[Theory]
	[InlineData("\"brand_new\"")]
	[InlineData("\"\"")]
	[InlineData("99")]
	[InlineData("{\"nested\":1}")]
	[InlineData("[1]")]
	public void UnknownPingStatusAndErrorCode_ReadAsUnknown(string value)
	{
		var ping = JsonConvert.DeserializeObject<PingResponse>(
			$"{{\"type\":\"ping\",\"status\":{value},\"errorCode\":{value},\"version\":\"2.0.0\"}}")!;
		Assert.Equal(PingStatus.Unknown, ping.Status);
		Assert.Equal(PipeErrorCode.Unknown, ping.ErrorCode);
		Assert.Equal("2.0.0", ping.Version);
	}

	[Fact]
	public void NullErrorCode_StaysNull()
	{
		var ping = JsonConvert.DeserializeObject<PingResponse>("{\"type\":\"ping\",\"status\":\"ready\",\"errorCode\":null}")!;
		Assert.Equal(PingStatus.Ready, ping.Status);
		Assert.Null(ping.ErrorCode);
	}

	[Fact]
	public void KnownAndMissingPipeEnums_ReadAsBefore()
	{
		var ping = JsonConvert.DeserializeObject<PingResponse>("{\"type\":\"ping\",\"status\":\"no_database\"}")!;
		Assert.Equal(PingStatus.NoDatabase, ping.Status);
		Assert.Null(ping.ErrorCode);
	}
}

public class SettingsMergeTests
{
	[Fact]
	public void Merge_KeepsKeysNotSent_OverwritesSent_ReplacesListWhole()
	{
		const string stored = "{\"futureKey\":1,\"addPasskeyTag\":false,\"createPrfSecret\":false,\"algorithmPreferences\":[{\"algorithm\":\"ES256\",\"enabled\":true},{\"algorithm\":-37,\"enabled\":false}]}";
		var changes = JObject.Parse("{\"addPasskeyTag\":true,\"algorithmPreferences\":[{\"algorithm\":\"EdDSA\",\"enabled\":true}]}");
		var merged = JObject.Parse(SettingsStorage.MergeJson(stored, changes));
		Assert.Equal(1, (int)merged["futureKey"]!);
		Assert.False((bool)merged["createPrfSecret"]!);
		Assert.True((bool)merged["addPasskeyTag"]!);
		Assert.Single((JArray)merged["algorithmPreferences"]!);
	}

	[Theory]
	[InlineData(null)]
	[InlineData("")]
	[InlineData("not json")]
	[InlineData("[1]")]
	public void Merge_UnreadableStored_MergesOntoEmpty(string? stored)
	{
		var merged = JObject.Parse(SettingsStorage.MergeJson(stored, JObject.Parse("{\"addPasskeyTag\":false}")));
		Assert.Single(merged.Properties());
	}

	[Fact]
	public void Merge_KeepsDateLikeStringsAsWritten()
	{
		var merged = SettingsStorage.MergeJson("{\"entryTitleTemplate\":\"2026-12-12T10:00:00\"}", new JObject());
		Assert.Equal("{\"entryTitleTemplate\":\"2026-12-12T10:00:00\"}", merged);
	}

	[Fact]
	public void CheckForPluginUpdatesKey_MatchesTheSetting()
	{
		var settings = SettingsStorage.ParseStored($"{{\"{SettingsStorage.CheckForPluginUpdatesKey}\":false}}");
		Assert.False(settings.CheckForPluginUpdates);
	}
}

public class AlgorithmKeepUnknownTests
{
	private const PasskeyAlgorithm PS256 = (PasskeyAlgorithm)(-37);
	private const PasskeyAlgorithm PS384 = (PasskeyAlgorithm)(-38);

	private static List<AlgorithmPreference> Prefs(params (PasskeyAlgorithm alg, bool enabled)[] items) =>
		items.Select(i => new AlgorithmPreference(i.alg, i.enabled)).ToList();

	private static void AssertSame(List<AlgorithmPreference> expected, List<AlgorithmPreference> actual)
	{
		Assert.Equal(expected.Select(p => (p.Algorithm, p.Enabled)), actual.Select(p => (p.Algorithm, p.Enabled)));
	}

	[Fact]
	public void UnchangedList_RoundTripsToCurrent()
	{
		var current = Prefs((PS256, true), (PasskeyAlgorithm.ES256, true), (PS384, false), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		AssertSame(current, AlgorithmPreference.KeepUnknown(AlgorithmPreference.Sanitize(current), current));
	}

	[Fact]
	public void ReorderedList_KeepsUnknownAfterItsPredecessor()
	{
		var current = Prefs((PasskeyAlgorithm.ES256, true), (PS256, false), (PasskeyAlgorithm.EdDSA, true));
		var edited = Prefs((PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.ES256, false));
		AssertSame(Prefs((PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.ES256, false), (PS256, false)),
			AlgorithmPreference.KeepUnknown(edited, current));
	}

	[Fact]
	public void UnreadableAndRepeatedEntries_AreNotCarried()
	{
		var current = Prefs((PasskeyAlgorithm.ES256, true), (0, true), (PS256, true), (PS256, false));
		AssertSame(Prefs((PasskeyAlgorithm.ES256, true), (PS256, true)),
			AlgorithmPreference.KeepUnknown(Prefs((PasskeyAlgorithm.ES256, true)), current));
	}
}

public class SettingsVersionTests
{
	[Theory]
	[InlineData("2.0.0", "2.1.0-rc1")]
	[InlineData("2.1.0-rc1", "2.1.0")]
	[InlineData("2.1.0-dev+abc123", "2.1.0")]
	[InlineData("1.8.0", "2.0.0-dev")]
	[InlineData("2.0.9", "2.0.10")]
	public void Lower_RanksBelowHigher(string lower, string higher)
	{
		Assert.True(SettingsVersion.Parse(lower)!.Value.CompareTo(SettingsVersion.Parse(higher)!.Value) < 0);
		Assert.True(SettingsVersion.Parse(higher)!.Value.CompareTo(SettingsVersion.Parse(lower)!.Value) > 0);
	}

	[Theory]
	[InlineData("2.0", "2.0.0")]
	[InlineData("2.0.0", "2.0.0.0")]
	[InlineData("2.0.0+abc", "2.0.0")]
	[InlineData("2.0.0-rc1", "2.0.0-rc2")]
	public void Equal_RankEqual(string a, string b)
	{
		Assert.Equal(0, SettingsVersion.Parse(a)!.Value.CompareTo(SettingsVersion.Parse(b)!.Value));
	}

	[Theory]
	[InlineData(null)]
	[InlineData("")]
	[InlineData("unknown")]
	[InlineData("2")]
	public void Unreadable_IsNull(string? version)
	{
		Assert.Null(SettingsVersion.Parse(version));
	}
}

public class SettingsStartupMigrationTests
{
	private static readonly PasskeyAlgorithm[] DefaultOrder2_0 =
	{
		PasskeyAlgorithm.MLDSA87, PasskeyAlgorithm.MLDSA65, PasskeyAlgorithm.MLDSA44,
		PasskeyAlgorithm.ES512, PasskeyAlgorithm.ES384,
		PasskeyAlgorithm.RS256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.ES256,
	};

	private const string OldDefaultList =
		"[{\"algorithm\":\"ES256\",\"enabled\":true},{\"algorithm\":\"EdDSA\",\"enabled\":true},{\"algorithm\":\"RS256\",\"enabled\":true}]";

	[Fact]
	public void FreshInstall_WritesOnlyTheStamp()
	{
		var result = SettingsMigration.MigrateStored(null, null, "2.0.0");
		Assert.Null(result.Json);
		Assert.Equal("2.0.0", result.Stamp);
		Assert.Empty(result.Applied);
	}

	[Theory]
	[InlineData(null)]
	[InlineData("garbage")]
	public void BeforeTwoPointZero_RunsEveryMigration_WritesOnlyChangedKeys(string? stamp)
	{
		string stored = "{\"futureKey\":1,\"addPasskeyTag\":false,\"algorithmPreferences\":" + OldDefaultList + "}";
		var result = SettingsMigration.MigrateStored(stored, stamp, "2.0.0+abc");
		Assert.Equal(SettingsMigration.Migrations, result.Applied);
		Assert.Equal("2.0.0+abc", result.Stamp);

		var json = JObject.Parse(result.Json);
		Assert.Equal(new[] { "futureKey", "addPasskeyTag", "algorithmPreferences" }, json.Properties().Select(p => p.Name));
		var list = JsonConvert.DeserializeObject<List<AlgorithmPreference>>(json["algorithmPreferences"]!.ToString())!;
		Assert.Equal(DefaultOrder2_0, list.Select(p => p.Algorithm));
	}

	[Fact]
	public void ChangedList_KeepsItsOrder_AppendsMissingOff()
	{
		const string stored = "{\"algorithmPreferences\":[{\"algorithm\":\"RS256\",\"enabled\":true},{\"algorithm\":\"ES256\",\"enabled\":false}]}";
		var result = SettingsMigration.MigrateStored(stored, null, "2.0.0");
		var list = JsonConvert.DeserializeObject<List<AlgorithmPreference>>(JObject.Parse(result.Json)["algorithmPreferences"]!.ToString())!;
		Assert.Equal(new[] { PasskeyAlgorithm.RS256, PasskeyAlgorithm.ES256 }, list.Take(2).Select(p => p.Algorithm));
		Assert.Equal(new[] { true, false }, list.Take(2).Select(p => p.Enabled));
		Assert.All(list.Skip(2), p => Assert.False(p.Enabled));
		Assert.Equal(DefaultOrder2_0.Length, list.Count);
	}

	[Fact]
	public void NothingToChange_StampsWithoutWriting()
	{
		var complete = JsonConvert.SerializeObject(new { algorithmPreferences = DefaultOrder2_0.Select(a => new AlgorithmPreference(a, true)) });
		var result = SettingsMigration.MigrateStored(complete, null, "2.0.0");
		Assert.Null(result.Json);
		Assert.Equal("2.0.0", result.Stamp);
	}

	[Theory]
	[InlineData("2.0.0", "2.0.0")]
	[InlineData("2.1.0", "2.0.0")]
	[InlineData("2.1.0-rc1", "2.0.0")]
	public void StampAtOrAboveEveryMigration_DoesNothing(string stamp, string own)
	{
		var result = SettingsMigration.MigrateStored("{\"algorithmPreferences\":" + OldDefaultList + "}", stamp, own);
		Assert.Null(result.Json);
		Assert.Null(result.Stamp);
		Assert.Empty(result.Applied);
	}

	[Fact]
	public void FinalRelease_RunsItsMigrationAgainForItsPreview()
	{
		var result = SettingsMigration.MigrateStored("{\"algorithmPreferences\":" + OldDefaultList + "}", "2.0.0-rc1", "2.0.0");
		Assert.Single(result.Applied);
		Assert.Equal("2.0.0", result.Stamp);
	}

	[Fact]
	public void DevBuild_RunsItsMigrationEveryStart_WithoutRaisingTheStamp()
	{
		var result = SettingsMigration.MigrateStored("{\"algorithmPreferences\":" + OldDefaultList + "}", "2.0.0-dev+abc", "2.0.0-dev+abc");
		Assert.Single(result.Applied);
		Assert.Null(result.Stamp);
	}

	[Theory]
	[InlineData("not json", "2.0.0")]
	[InlineData("[1]", "2.0.0")]
	[InlineData("{}", "unknown")]
	[InlineData(null, "unknown")]
	public void UnreadableStoredOrOwnVersion_DoesNothing(string? stored, string own)
	{
		var result = SettingsMigration.MigrateStored(stored, null, own);
		Assert.Null(result.Json);
		Assert.Null(result.Stamp);
	}

	[Fact]
	public void EveryMigration_IsSafeToRunTwice()
	{
		foreach (var migration in SettingsMigration.Migrations)
		{
			var settings = SettingsStorage.ParseStored("{\"algorithmPreferences\":[{\"algorithm\":\"RS256\",\"enabled\":false},{\"algorithm\":\"ES256\",\"enabled\":true}]}");
			migration.Apply(settings);
			string once = JsonConvert.SerializeObject(settings);
			migration.Apply(settings);
			Assert.Equal(once, JsonConvert.SerializeObject(settings));
		}
	}

	[Fact]
	public void MigrationList_IsAscendingFinalAndNamedByVersion()
	{
		SettingsVersion? previous = null;
		foreach (var migration in SettingsMigration.Migrations)
		{
			Assert.Equal("Migration_" + migration.Version.Replace('.', '_'), migration.GetType().Name);
			var version = SettingsVersion.Parse(migration.Version);
			Assert.NotNull(version);
			Assert.False(version.Value.IsPrerelease);
			Assert.DoesNotContain("+", migration.Version);
			if (previous != null) Assert.True(previous.Value.CompareTo(version.Value) < 0);
			previous = version;
		}
	}
}
