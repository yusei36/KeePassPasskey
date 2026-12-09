// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using KeePassPasskey.Passkey;
using KeePassPasskey.Storage;
using KeePassPasskeyShared.Passkey;
using KeePassPasskeyShared.Settings;
using Newtonsoft.Json;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class AlgorithmSelectorTests
{
	private const int ES256 = (int)PasskeyAlgorithm.ES256;
	private const int EdDSA = (int)PasskeyAlgorithm.EdDSA;
	private const int RS256 = (int)PasskeyAlgorithm.RS256;
	private const int ES384 = -35;
	private const PasskeyAlgorithm MLDSA44 = PasskeyAlgorithm.MLDSA44;
	private const PasskeyAlgorithm MLDSA65 = PasskeyAlgorithm.MLDSA65;
	private const PasskeyAlgorithm MLDSA87 = PasskeyAlgorithm.MLDSA87;

	private static List<AlgorithmPreference> Defaults => AlgorithmPreference.CreateDefaults();

	private static List<AlgorithmPreference> Prefs(params (PasskeyAlgorithm alg, bool enabled)[] items)
	{
		var list = new List<AlgorithmPreference>();
		foreach (var (alg, enabled) in items) list.Add(new AlgorithmPreference(alg, enabled));
		return list;
	}

	[Fact]
	public void PreferenceOrder_Default_IgnoresWebsiteOrder()
	{
		Assert.Equal(PasskeyAlgorithm.ES256,
			AlgorithmSelector.Select(new[] { EdDSA, RS256, ES256 }, AlgorithmSelectionMode.PreferenceOrder, Defaults));
	}

	[Fact]
	public void RelyingPartyOrder_TakesFirstRequestedSupported()
	{
		Assert.Equal(PasskeyAlgorithm.EdDSA,
			AlgorithmSelector.Select(new[] { ES384, EdDSA, RS256, ES256 }, AlgorithmSelectionMode.RelyingPartyOrder, Defaults));
	}

	[Fact]
	public void PreferenceOrder_FollowsCustomOrder()
	{
		var prefs = Prefs((PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.RS256, true));
		Assert.Equal(PasskeyAlgorithm.EdDSA,
			AlgorithmSelector.Select(new[] { ES256, EdDSA }, AlgorithmSelectionMode.PreferenceOrder, prefs));
		Assert.Equal(PasskeyAlgorithm.ES256,
			AlgorithmSelector.Select(new[] { RS256, ES256 }, AlgorithmSelectionMode.PreferenceOrder, prefs));
	}

	[Theory]
	[InlineData(AlgorithmSelectionMode.PreferenceOrder)]
	[InlineData(AlgorithmSelectionMode.RelyingPartyOrder)]
	public void DisabledAlgorithm_IsNeverChosen(AlgorithmSelectionMode mode)
	{
		var prefs = Prefs((PasskeyAlgorithm.ES256, false), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		Assert.Equal(PasskeyAlgorithm.RS256, AlgorithmSelector.Select(new[] { ES256, RS256 }, mode, prefs));
	}

	[Fact]
	public void OnlyDisabledRequested_ReturnsNull()
	{
		var edDsaOnly = Prefs((PasskeyAlgorithm.ES256, false), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, false));
		Assert.Null(AlgorithmSelector.Select(new[] { ES256, RS256 }, AlgorithmSelectionMode.PreferenceOrder, edDsaOnly));
	}

	[Fact]
	public void NothingSupportedRequested_ReturnsNull()
	{
		Assert.Null(AlgorithmSelector.Select(new[] { ES384 }, AlgorithmSelectionMode.RelyingPartyOrder, Defaults));
	}

	[Fact]
	public void EmptyRequest_UsesWebAuthnDefaults()
	{
		Assert.Equal(PasskeyAlgorithm.ES256, AlgorithmSelector.Select(null!, AlgorithmSelectionMode.PreferenceOrder, Defaults));
		var noEs256 = Prefs((PasskeyAlgorithm.ES256, false), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		Assert.Equal(PasskeyAlgorithm.RS256, AlgorithmSelector.Select(new int[0], AlgorithmSelectionMode.PreferenceOrder, noEs256));
	}

	// The duplicate and the unknown -35 are dropped; RS256 is switched off, so what the list lacks is appended off.
	[Fact]
	public void Normalize_RepairsStoredList()
	{
		var stored = Prefs((PasskeyAlgorithm.RS256, false), (PasskeyAlgorithm.RS256, true), ((PasskeyAlgorithm)ES384, true), (PasskeyAlgorithm.EdDSA, true));
		var result = AlgorithmPreference.Normalize(stored);
		Assert.Equal(new[] { PasskeyAlgorithm.RS256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.ES256, MLDSA65, MLDSA87, MLDSA44 }, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { false, true, false, false, false, false }, result.ConvertAll(p => p.Enabled));
	}

	// A list saved before ML-DSA existed with one algorithm off: ML-DSA is appended off; the user's own order and switches stay.
	[Fact]
	public void Normalize_CustomListFromOlderVersion_AppendsMLDsaDisabled()
	{
		var stored = Prefs((PasskeyAlgorithm.RS256, true), (PasskeyAlgorithm.ES256, false), (PasskeyAlgorithm.EdDSA, true));
		var result = AlgorithmPreference.Normalize(stored);
		Assert.Equal(new[] { PasskeyAlgorithm.RS256, PasskeyAlgorithm.ES256, PasskeyAlgorithm.EdDSA, MLDSA65, MLDSA87, MLDSA44 }, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { true, false, true, false, false, false }, result.ConvertAll(p => p.Enabled));
	}

	// The default of an older version, never touched: it follows the new default, ML-DSA on at the end.
	[Fact]
	public void Normalize_UntouchedOldDefault_AppendsMLDsaEnabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		var result = AlgorithmPreference.Normalize(stored);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// Any list with nothing switched off gets the rest appended on, whatever its length.
	[Fact]
	public void Normalize_AllOnLongerList_AppendsRestEnabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true), (MLDSA65, true));
		var result = AlgorithmPreference.Normalize(stored);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// The check runs after the duplicate is dropped, so a stray duplicate doesn't turn ML-DSA off.
	[Fact]
	public void Normalize_AllOnWithDuplicate_AppendsMLDsaEnabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true), (PasskeyAlgorithm.RS256, false));
		var result = AlgorithmPreference.Normalize(stored);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// Only switching an algorithm off restricts the list; reordering it does not.
	[Fact]
	public void Normalize_ReorderedAllOn_AppendsMLDsaEnabled()
	{
		var stored = Prefs((PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.RS256, true));
		var result = AlgorithmPreference.Normalize(stored);
		Assert.Equal(new[] { PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.ES256, PasskeyAlgorithm.RS256, MLDSA65, MLDSA87, MLDSA44 }, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	[Fact]
	public void Normalize_OldDefaultWithOneSwitchedOff_AppendsMLDsaDisabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, false), (PasskeyAlgorithm.RS256, true));
		var result = AlgorithmPreference.Normalize(stored);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { true, false, true, false, false, false }, result.ConvertAll(p => p.Enabled));
	}

	// An administrator's list is never widened, even when it looks like an untouched default.
	[Fact]
	public void Normalize_EnforcedOldDefault_AppendsMLDsaDisabled()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		var result = AlgorithmPreference.Normalize(stored, enforced: true);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { true, true, true, false, false, false }, result.ConvertAll(p => p.Enabled));
	}

	[Fact]
	public void Normalize_EmptyOrNull_GivesDefaults()
	{
		foreach (var stored in new[] { new List<AlgorithmPreference>(), null })
		{
			var result = AlgorithmPreference.Normalize(stored!);
			Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
			Assert.All(result, p => Assert.True(p.Enabled));
		}
	}

	// Enforced JSON without "algorithmPreferences" keeps the class defaults: all six present, so none is appended off.
	[Theory]
	[InlineData("")]
	[InlineData("{\"checkForPluginUpdates\":false}")]
	public void Normalize_EnforcedWithoutList_KeepsAllEnabled(string json)
	{
		var settings = SettingsStorage.ParseEnforced(json);
		var result = AlgorithmPreference.Normalize(settings.AlgorithmPreferences, enforced: true);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	// A list that already holds ML-DSA keeps the user's placement of it.
	[Fact]
	public void Normalize_KeepsStoredMLDsaPlacement()
	{
		var stored = Prefs((PasskeyAlgorithm.ES256, true), (MLDSA65, false), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true), (MLDSA44, true), (MLDSA87, true));
		var result = AlgorithmPreference.Normalize(stored);
		Assert.Equal(stored.ConvertAll(p => p.Algorithm), result.ConvertAll(p => p.Algorithm));
		Assert.Equal(stored.ConvertAll(p => p.Enabled), result.ConvertAll(p => p.Enabled));
	}

	// By default ML-DSA is used only when the website offers nothing else this plugin supports.
	[Fact]
	public void PreferenceOrder_Default_UsesMLDsaOnlyAsLastChoice()
	{
		Assert.Equal(PasskeyAlgorithm.ES256,
			AlgorithmSelector.Select(new[] { (int)MLDSA65, ES256 }, AlgorithmSelectionMode.PreferenceOrder, Defaults));
		Assert.Equal(MLDSA65,
			AlgorithmSelector.Select(new[] { (int)MLDSA44, (int)MLDSA87, (int)MLDSA65 }, AlgorithmSelectionMode.PreferenceOrder, Defaults));
		Assert.Equal(MLDSA87,
			AlgorithmSelector.Select(new[] { (int)MLDSA44, (int)MLDSA87 }, AlgorithmSelectionMode.PreferenceOrder, Defaults));
	}

	// An enforced list is not widened to ML-DSA, so a website asking only for ML-DSA gets nothing,
	// even with everything on; the same list as the user's own gets ML-DSA.
	[Fact]
	public void Select_EnforcedList_DoesNotEnableMissingMLDsa()
	{
		var oldDefault = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		int[] mlDsaOnly = { (int)MLDSA65, (int)MLDSA44 };
		Assert.Null(AlgorithmSelector.Select(mlDsaOnly, AlgorithmSelectionMode.PreferenceOrder, oldDefault, enforced: true));
		Assert.Equal(MLDSA65, AlgorithmSelector.Select(mlDsaOnly, AlgorithmSelectionMode.PreferenceOrder, oldDefault, enforced: false));
	}

	// A list the user restricted to ES256 by switching the others off is not widened either.
	[Fact]
	public void Select_RestrictedList_DoesNotEnableMissingMLDsa()
	{
		var es256Only = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, false), (PasskeyAlgorithm.RS256, false));
		Assert.Null(AlgorithmSelector.Select(new[] { (int)MLDSA65 }, AlgorithmSelectionMode.PreferenceOrder, es256Only));
	}

	[Fact]
	public void Select_UntouchedOldDefault_UsesMLDsaWhenOnlyChoice()
	{
		var oldDefault = Prefs((PasskeyAlgorithm.ES256, true), (PasskeyAlgorithm.EdDSA, true), (PasskeyAlgorithm.RS256, true));
		Assert.Equal(MLDSA65,
			AlgorithmSelector.Select(new[] { (int)MLDSA44, (int)MLDSA65 }, AlgorithmSelectionMode.PreferenceOrder, oldDefault, enforced: false));
	}

	// Stored entries all off: what is appended is off too, and the defaults take over.
	[Fact]
	public void Normalize_AllDisabled_FallsBackToDefaults()
	{
		var stored = Prefs((PasskeyAlgorithm.EdDSA, false), (PasskeyAlgorithm.ES256, false), (PasskeyAlgorithm.RS256, false));
		var result = AlgorithmPreference.Normalize(stored);
		Assert.Equal(AlgorithmPreference.DefaultOrder, result.ConvertAll(p => p.Algorithm));
		Assert.All(result, p => Assert.True(p.Enabled));
	}

	private const string EdDsaFirstJson =
		"{\"algorithmPreferences\":[{\"algorithm\":\"EdDSA\",\"enabled\":true},{\"algorithm\":\"ES256\",\"enabled\":false}]}";

	// The list must replace the initialized defaults, not be appended to them.
	[Fact]
	public void Settings_StoredListReplacesDefaults()
	{
		var settings = JsonConvert.DeserializeObject<KeePassPasskeySettings>(EdDsaFirstJson)!;
		Assert.Equal(new[] { PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.ES256 }, settings.AlgorithmPreferences.ConvertAll(p => p.Algorithm));
		Assert.Equal(2, settings.Clone().AlgorithmPreferences.Count);
	}

	[Fact]
	public void Settings_EnforcedListReplacesDefaults()
	{
		var settings = SettingsStorage.ParseEnforced(EdDsaFirstJson);
		Assert.Equal(new[] { PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.ES256 }, settings.AlgorithmPreferences.ConvertAll(p => p.Algorithm));
	}

	[Fact]
	public void Settings_DefaultsRoundTrip()
	{
		var settings = new KeePassPasskeySettings();
		Assert.Equal(settings, settings.Clone());
		Assert.Equal(AlgorithmSelectionMode.PreferenceOrder, settings.AlgorithmSelectionMode);
		Assert.Equal(AlgorithmPreference.DefaultOrder, settings.AlgorithmPreferences.ConvertAll(p => p.Algorithm));
	}
}
