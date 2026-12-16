// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using KeePassPasskey.Passkey;
using KeePassPasskey.Storage;
using KeePassPasskey.Storage.Migrations;
using KeePassPasskeyShared.Passkey;
using KeePassPasskeyShared.Settings;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

// The algorithm list of settings saved before 2.0, through NewAlgorithmsMigration.
public class SettingsMigrationTests
{
	private const int PS256 = -37;
	private const PasskeyAlgorithm ES384 = PasskeyAlgorithm.ES384;
	private const PasskeyAlgorithm ES512 = PasskeyAlgorithm.ES512;
	private const PasskeyAlgorithm MLDSA44 = PasskeyAlgorithm.MLDSA44;
	private const PasskeyAlgorithm MLDSA65 = PasskeyAlgorithm.MLDSA65;
	private const PasskeyAlgorithm MLDSA87 = PasskeyAlgorithm.MLDSA87;

	private static readonly PasskeyAlgorithm[] DefaultOrder2_0 =
	{
		PasskeyAlgorithm.MLDSA87, PasskeyAlgorithm.MLDSA65, PasskeyAlgorithm.MLDSA44,
		PasskeyAlgorithm.ES512, PasskeyAlgorithm.ES384,
		PasskeyAlgorithm.RS256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.ES256,
	};

	private static List<AlgorithmPreference> Prefs(params (PasskeyAlgorithm alg, bool enabled)[] items)
	{
		var list = new List<AlgorithmPreference>();
		foreach (var (alg, enabled) in items) list.Add(new AlgorithmPreference(alg, enabled));
		return list;
	}

	private static List<AlgorithmPreference> Migrate(List<AlgorithmPreference>? stored)
	{
		var settings = new KeePassPasskeySettings { AlgorithmPreferences = stored! };
		new NewAlgorithmsMigration().Apply(settings);
		return settings.AlgorithmPreferences;
	}

	// The duplicate is dropped, the unknown -37 keeps its place and switch, RS256 is off, so what the list lacks is appended off.
	[Fact]
	public void Migrate_RepairsStoredList_KeepsUnknown()
	{
		var stored = Prefs((PasskeyAlgorithm.RS256, false), (PasskeyAlgorithm.RS256, true), ((PasskeyAlgorithm)PS256, true), (PasskeyAlgorithm.EdDSA, true));
		var result = Migrate(stored);
		Assert.Equal(new[] { PasskeyAlgorithm.RS256, (PasskeyAlgorithm)PS256, PasskeyAlgorithm.EdDSA, MLDSA87, MLDSA65, MLDSA44, ES512, ES384, PasskeyAlgorithm.ES256 }, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { false, true, true, false, false, false, false, false, false }, result.ConvertAll(p => p.Enabled));
	}

	// A list saved by an older version with one algorithm off: the new ones are appended off; the user's own order and switches stay.
	[Fact]
	public void Migrate_CustomListFromOlderVersion_AppendsNewDisabled()
	{
		var stored = Prefs((PasskeyAlgorithm.RS256, true), (PasskeyAlgorithm.ES256, false), (PasskeyAlgorithm.EdDSA, true));
		var result = Migrate(stored);
		Assert.Equal(new[] { PasskeyAlgorithm.RS256, PasskeyAlgorithm.ES256, PasskeyAlgorithm.EdDSA, MLDSA87, MLDSA65, MLDSA44, ES512, ES384 }, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { true, false, true, false, false, false, false, false }, result.ConvertAll(p => p.Enabled));
	}

	// The default before 2.0, never changed: it becomes the new default.
	[Fact]
	public void Migrate_UntouchedOldDefault_BecomesNewDefault()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		var result = Migrate(stored);
		Assert.Equal(DefaultOrder2_0, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// Any list with nothing switched off gets the rest appended on, whatever its length.
	[Fact]
	public void Migrate_AllOnLongerList_AppendsRestEnabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true), (MLDSA65, true));
		var result = Migrate(stored);
		Assert.Equal(new[] { PasskeyAlgorithm.ES256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.RS256, MLDSA65, MLDSA87, MLDSA44, ES512, ES384 }, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// The check runs after the duplicate is dropped, so a stray duplicate doesn't turn ML-DSA off.
	[Fact]
	public void Migrate_AllOnWithDuplicate_AppendsMLDsaEnabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true), (PasskeyAlgorithm.RS256, false));
		var result = Migrate(stored);
		Assert.Equal(new[] { PasskeyAlgorithm.ES256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.RS256, MLDSA87, MLDSA65, MLDSA44, ES512, ES384 }, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// Only switching an algorithm off restricts the list; reordering it does not.
	[Fact]
	public void Migrate_ReorderedAllOn_AppendsMLDsaEnabled()
	{
		var stored = Prefs((PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.RS256, true));
		var result = Migrate(stored);
		Assert.Equal(new[] { PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.ES256, PasskeyAlgorithm.RS256, MLDSA87, MLDSA65, MLDSA44, ES512, ES384 }, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	[Fact]
	public void Migrate_OldDefaultWithOneSwitchedOff_AppendsMLDsaDisabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, false), (PasskeyAlgorithm.RS256, true));
		var result = Migrate(stored);
		Assert.Equal(new[] { PasskeyAlgorithm.ES256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.RS256, MLDSA87, MLDSA65, MLDSA44, ES512, ES384 }, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { true, false, true, false, false, false, false, false }, result.ConvertAll(p => p.Enabled));
	}

	// An administrator's list is used as written, even when it looks like an untouched default.
	[Fact]
	public void EnforcedOldDefault_IsUsedAsWritten()
	{
		var settings = SettingsStorage.ParseEnforced(
			"{\"algorithmPreferences\":[{\"algorithm\":\"ES256\",\"enabled\":true},{\"algorithm\":\"EdDSA\",\"enabled\":true},{\"algorithm\":\"RS256\",\"enabled\":true}]}");
		Assert.Equal(new[] { PasskeyAlgorithm.ES256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.RS256 }, settings.AlgorithmPreferences.ConvertAll(p => p.Algorithm));
	}

	[Fact]
	public void Migrate_EmptyOrNull_GivesDefaults()
	{
		foreach (var stored in new[] { new List<AlgorithmPreference>(), null })
		{
			var result = Migrate(stored);
			Assert.Equal(DefaultOrder2_0, result.ConvertAll(p => p.Algorithm));
			Assert.All(result, p => Assert.True(p.Enabled));
		}
	}

	// Enforced JSON without "algorithmPreferences" keeps the class defaults, all on.
	[Theory]
	[InlineData("")]
	[InlineData("{\"checkForPluginUpdates\":false}")]
	public void EnforcedWithoutList_KeepsAllEnabled(string json)
	{
		var result = SettingsStorage.ParseEnforced(json).AlgorithmPreferences;
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// A list that already holds ML-DSA keeps the user's placement of it.
	[Fact]
	public void Migrate_KeepsStoredMLDsaPlacement()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (MLDSA65, false), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true), (MLDSA44, true), (MLDSA87, true));
		var result = Migrate(stored);
		Assert.Equal(stored.ConvertAll(p => p.Algorithm), result.GetRange(0, 6).ConvertAll(p => p.Algorithm));
		Assert.Equal(stored.ConvertAll(p => p.Enabled), result.GetRange(0, 6).ConvertAll(p => p.Enabled));
		Assert.Equal(new[] { (ES512, false), (ES384, false) }, result.GetRange(6, 2).ConvertAll(p => (p.Algorithm, p.Enabled)));
	}

	// An enforced list is not widened to ML-DSA, so a website asking only for ML-DSA gets nothing,
	// even with everything on; the same list as the user's own gets ML-DSA.
	[Fact]
	public void Select_EnforcedList_DoesNotEnableMissingMLDsa()
	{
		var oldDefault = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		int[] mlDsaOnly = { (int)MLDSA65, (int)MLDSA44 };
		Assert.Null(AlgorithmSelector.Select(mlDsaOnly, AlgorithmSelectionMode.PreferenceOrder, oldDefault));
		Assert.Equal(MLDSA65, AlgorithmSelector.Select(mlDsaOnly, AlgorithmSelectionMode.PreferenceOrder, Migrate(oldDefault)));
	}

	// A list the user restricted to ES256 by switching the others off is not widened either.
	[Fact]
	public void Select_RestrictedList_DoesNotEnableMissingMLDsa()
	{
		var es256Only = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, false), (PasskeyAlgorithm.RS256, false));
		Assert.Null(AlgorithmSelector.Select(new[] { (int)MLDSA65 }, AlgorithmSelectionMode.PreferenceOrder, Migrate(es256Only)));
	}

	[Fact]
	public void Select_UntouchedOldDefault_UsesMLDsaWhenOnlyChoice()
	{
		var oldDefault = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		Assert.Equal(MLDSA65,
			AlgorithmSelector.Select(new[] { (int)MLDSA44, (int)MLDSA65 }, AlgorithmSelectionMode.PreferenceOrder, Migrate(oldDefault)));
	}

	// A list that already has ML-DSA but no ES384/ES512: with nothing off, a website offering only ES384 gets it.
	// Restricted, or enforced and so used as written, it does not.
	[Fact]
	public void Select_ListWithoutEs384_FollowsAppendRule()
	{
		var all = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true), (MLDSA65, true), (MLDSA87, true), (MLDSA44, true));
		var restricted = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true), (MLDSA65, false), (MLDSA87, false), (MLDSA44, false));
		int[] es384Only = { (int)ES384 };
		Assert.Equal(ES384, AlgorithmSelector.Select(es384Only, AlgorithmSelectionMode.PreferenceOrder, Migrate(all)));
		Assert.Null(AlgorithmSelector.Select(es384Only, AlgorithmSelectionMode.PreferenceOrder, Migrate(restricted)));
		Assert.Null(AlgorithmSelector.Select(es384Only, AlgorithmSelectionMode.PreferenceOrder, all));
	}

	// Stored entries all off: what is appended is off too, and the defaults take over.
	[Fact]
	public void Migrate_AllDisabled_FallsBackToDefaults()
	{
		var stored = Prefs((PasskeyAlgorithm.EdDSA, false), (PasskeyAlgorithm.ES256, false), (PasskeyAlgorithm.RS256, false));
		var result = Migrate(stored);
		Assert.Equal(DefaultOrder2_0, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// A stored 1.8 settings default gets the 2.0 default list, and nothing else changes.
	[Fact]
	public void Migrate_OldDefaultSettings_BecomeDefaults()
	{
		var settings = new KeePassPasskeySettings { AlgorithmPreferences = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true)) };
		new NewAlgorithmsMigration().Apply(settings);
		var expected = new KeePassPasskeySettings { AlgorithmPreferences = new List<AlgorithmPreference>() };
		foreach (var a in DefaultOrder2_0) expected.AlgorithmPreferences.Add(new AlgorithmPreference(a, true));
		Assert.Equal(expected, settings);
	}

	// Migrating twice gives the same result, so preview users can run it again with the final release.
	[Fact]
	public void Migrate_IsIdempotent()
	{
		var stored = Prefs((PasskeyAlgorithm.RS256, true), (PasskeyAlgorithm.ES256, false), (PasskeyAlgorithm.EdDSA, true));
		var once = Migrate(stored);
		var twice = Migrate(once);
		Assert.Equal(once.ConvertAll(p => (p.Algorithm, p.Enabled)), twice.ConvertAll(p => (p.Algorithm, p.Enabled)));
	}

	// Sanitize only repairs: the duplicate and the unknown -37 go, nothing is appended.
	[Fact]
	public void Sanitize_RepairsWithoutAppending()
	{
		var stored = Prefs((PasskeyAlgorithm.RS256, false), (PasskeyAlgorithm.RS256, true), ((PasskeyAlgorithm)PS256, true), (PasskeyAlgorithm.EdDSA, true));
		var result = AlgorithmPreference.Sanitize(stored);
		Assert.Equal(new[] { PasskeyAlgorithm.RS256, PasskeyAlgorithm.EdDSA }, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { false, true }, result.ConvertAll(p => p.Enabled));
	}
}
