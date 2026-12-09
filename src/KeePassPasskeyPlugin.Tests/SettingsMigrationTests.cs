// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using KeePassPasskey.Passkey;
using KeePassPasskey.Storage;
using KeePassPasskeyShared.Passkey;
using KeePassPasskeyShared.Settings;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class SettingsMigrationTests
{
	private const int ES384 = -35;
	private const PasskeyAlgorithm MLDSA44 = PasskeyAlgorithm.MLDSA44;
	private const PasskeyAlgorithm MLDSA65 = PasskeyAlgorithm.MLDSA65;
	private const PasskeyAlgorithm MLDSA87 = PasskeyAlgorithm.MLDSA87;

	private static List<AlgorithmPreference> Prefs(params (PasskeyAlgorithm alg, bool enabled)[] items)
	{
		var list = new List<AlgorithmPreference>();
		foreach (var (alg, enabled) in items) list.Add(new AlgorithmPreference(alg, enabled));
		return list;
	}

	// The duplicate and the unknown -35 are dropped; RS256 is switched off, so what the list lacks is appended off.
	[Fact]
	public void Migrate_RepairsStoredList()
	{
		var stored = Prefs((PasskeyAlgorithm.RS256, false), (PasskeyAlgorithm.RS256, true), ((PasskeyAlgorithm)ES384, true), (PasskeyAlgorithm.EdDSA, true));
		var result = SettingsMigration.MigrateAlgorithmPreferences(stored, enforced: false);
		Assert.Equal(new[] { PasskeyAlgorithm.RS256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.ES256, MLDSA65, MLDSA87, MLDSA44 }, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { false, true, false, false, false, false }, result.ConvertAll(p => p.Enabled));
	}

	// A list saved before ML-DSA existed with one algorithm off: ML-DSA is appended off; the user's own order and switches stay.
	[Fact]
	public void Migrate_CustomListFromOlderVersion_AppendsMLDsaDisabled()
	{
		var stored = Prefs((PasskeyAlgorithm.RS256, true), (PasskeyAlgorithm.ES256, false), (PasskeyAlgorithm.EdDSA, true));
		var result = SettingsMigration.MigrateAlgorithmPreferences(stored, enforced: false);
		Assert.Equal(new[] { PasskeyAlgorithm.RS256, PasskeyAlgorithm.ES256, PasskeyAlgorithm.EdDSA, MLDSA65, MLDSA87, MLDSA44 }, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { true, false, true, false, false, false }, result.ConvertAll(p => p.Enabled));
	}

	// The default of an older version, never touched: it follows the new default, ML-DSA on at the end.
	[Fact]
	public void Migrate_UntouchedOldDefault_AppendsMLDsaEnabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		var result = SettingsMigration.MigrateAlgorithmPreferences(stored, enforced: false);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// Any list with nothing switched off gets the rest appended on, whatever its length.
	[Fact]
	public void Migrate_AllOnLongerList_AppendsRestEnabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true), (MLDSA65, true));
		var result = SettingsMigration.MigrateAlgorithmPreferences(stored, enforced: false);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// The check runs after the duplicate is dropped, so a stray duplicate doesn't turn ML-DSA off.
	[Fact]
	public void Migrate_AllOnWithDuplicate_AppendsMLDsaEnabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true), (PasskeyAlgorithm.RS256, false));
		var result = SettingsMigration.MigrateAlgorithmPreferences(stored, enforced: false);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// Only switching an algorithm off restricts the list; reordering it does not.
	[Fact]
	public void Migrate_ReorderedAllOn_AppendsMLDsaEnabled()
	{
		var stored = Prefs((PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.RS256, true));
		var result = SettingsMigration.MigrateAlgorithmPreferences(stored, enforced: false);
		Assert.Equal(new[] { PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.ES256, PasskeyAlgorithm.RS256, MLDSA65, MLDSA87, MLDSA44 }, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	[Fact]
	public void Migrate_OldDefaultWithOneSwitchedOff_AppendsMLDsaDisabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, false), (PasskeyAlgorithm.RS256, true));
		var result = SettingsMigration.MigrateAlgorithmPreferences(stored, enforced: false);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { true, false, true, false, false, false }, result.ConvertAll(p => p.Enabled));
	}

	// An administrator's list is never widened, even when it looks like an untouched default.
	[Fact]
	public void Migrate_EnforcedOldDefault_AppendsMLDsaDisabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		var result = SettingsMigration.MigrateAlgorithmPreferences(stored, enforced: true);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { true, true, true, false, false, false }, result.ConvertAll(p => p.Enabled));
	}

	[Fact]
	public void Migrate_EmptyOrNull_GivesDefaults()
	{
		foreach (var stored in new[] { new List<AlgorithmPreference>(), null })
		{
			var result = SettingsMigration.MigrateAlgorithmPreferences(stored!, enforced: false);
			Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
			Assert.All(result, p => Assert.True(p.Enabled));
		}
	}

	// Enforced JSON without "algorithmPreferences" keeps the class defaults: all six present, so none is appended off.
	[Theory]
	[InlineData("")]
	[InlineData("{\"checkForPluginUpdates\":false}")]
	public void Migrate_EnforcedWithoutList_KeepsAllEnabled(string json)
	{
		var settings = SettingsStorage.ParseEnforced(json);
		var result = SettingsMigration.MigrateAlgorithmPreferences(settings.AlgorithmPreferences, enforced: true);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// A list that already holds ML-DSA keeps the user's placement of it.
	[Fact]
	public void Migrate_KeepsStoredMLDsaPlacement()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (MLDSA65, false), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true), (MLDSA44, true), (MLDSA87, true));
		var result = SettingsMigration.MigrateAlgorithmPreferences(stored, enforced: false);
		Assert.Equal(stored.ConvertAll(p => p.Algorithm), result.ConvertAll(p => p.Algorithm));
		Assert.Equal(stored.ConvertAll(p => p.Enabled), result.ConvertAll(p => p.Enabled));
	}

	// An enforced list is not widened to ML-DSA, so a website asking only for ML-DSA gets nothing,
	// even with everything on; the same list as the user's own gets ML-DSA.
	[Fact]
	public void Select_EnforcedList_DoesNotEnableMissingMLDsa()
	{
		var oldDefault = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		int[] mlDsaOnly = { (int)MLDSA65, (int)MLDSA44 };
		Assert.Null(AlgorithmSelector.Select(mlDsaOnly, AlgorithmSelectionMode.PreferenceOrder, SettingsMigration.MigrateAlgorithmPreferences(oldDefault, enforced: true)));
		Assert.Equal(MLDSA65, AlgorithmSelector.Select(mlDsaOnly, AlgorithmSelectionMode.PreferenceOrder, SettingsMigration.MigrateAlgorithmPreferences(oldDefault, enforced: false)));
	}

	// A list the user restricted to ES256 by switching the others off is not widened either.
	[Fact]
	public void Select_RestrictedList_DoesNotEnableMissingMLDsa()
	{
		var es256Only = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, false), (PasskeyAlgorithm.RS256, false));
		Assert.Null(AlgorithmSelector.Select(new[] { (int)MLDSA65 }, AlgorithmSelectionMode.PreferenceOrder, SettingsMigration.MigrateAlgorithmPreferences(es256Only, enforced: false)));
	}

	[Fact]
	public void Select_UntouchedOldDefault_UsesMLDsaWhenOnlyChoice()
	{
		var oldDefault = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		Assert.Equal(MLDSA65,
			AlgorithmSelector.Select(new[] { (int)MLDSA44, (int)MLDSA65 }, AlgorithmSelectionMode.PreferenceOrder, SettingsMigration.MigrateAlgorithmPreferences(oldDefault, enforced: false)));
	}

	// Stored entries all off: what is appended is off too, and the defaults take over.
	[Fact]
	public void Migrate_AllDisabled_FallsBackToDefaults()
	{
		var stored = Prefs((PasskeyAlgorithm.EdDSA, false), (PasskeyAlgorithm.ES256, false), (PasskeyAlgorithm.RS256, false));
		var result = SettingsMigration.MigrateAlgorithmPreferences(stored, enforced: false);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// Settings without a list keep the class defaults; a stored 1.8 list gets ML-DSA appended.
	[Fact]
	public void Migrate_Settings_AppendsToStoredList()
	{
		var settings = new KeePassPasskeySettings { AlgorithmPreferences = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true)) };
		var result = SettingsMigration.Migrate(settings, enforced: false);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.AlgorithmPreferences.ConvertAll(p => p.Algorithm));
		Assert.Equal(new KeePassPasskeySettings(), result);
	}

	// Migrating twice gives the same result, so it can run on every load.
	[Fact]
	public void Migrate_IsIdempotent()
	{
		var stored = Prefs((PasskeyAlgorithm.RS256, true), (PasskeyAlgorithm.ES256, false), (PasskeyAlgorithm.EdDSA, true));
		var once = SettingsMigration.MigrateAlgorithmPreferences(stored, enforced: false);
		var twice = SettingsMigration.MigrateAlgorithmPreferences(once, enforced: false);
		Assert.Equal(once.ConvertAll(p => (p.Algorithm, p.Enabled)), twice.ConvertAll(p => (p.Algorithm, p.Enabled)));
	}

	// Sanitize only repairs: the duplicate and the unknown -35 go, nothing is appended.
	[Fact]
	public void Sanitize_RepairsWithoutAppending()
	{
		var stored = Prefs((PasskeyAlgorithm.RS256, false), (PasskeyAlgorithm.RS256, true), ((PasskeyAlgorithm)ES384, true), (PasskeyAlgorithm.EdDSA, true));
		var result = AlgorithmPreference.Sanitize(stored);
		Assert.Equal(new[] { PasskeyAlgorithm.RS256, PasskeyAlgorithm.EdDSA }, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { false, true }, result.ConvertAll(p => p.Enabled));
	}
}
