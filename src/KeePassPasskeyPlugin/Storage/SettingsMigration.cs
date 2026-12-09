// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using System.Linq;
using KeePassPasskeyShared.Settings;

namespace KeePassPasskey.Storage;

/// <summary>
/// Brings settings saved by an older version up to date. Runs on every load and leaves current
/// settings unchanged, so the result is never written back: the user's next save stores it.
/// </summary>
internal static class SettingsMigration
{
	internal static KeePassPasskeySettings Migrate(KeePassPasskeySettings settings, bool enforced)
	{
		settings.AlgorithmPreferences = MigrateAlgorithmPreferences(settings.AlgorithmPreferences, enforced);
		return settings;
	}

	// Appends the supported algorithms a list lacks (added by a later version). They are on only when
	// nothing in the list is switched off: once the user has turned an algorithm off, the list is a
	// restriction, so they are added off, and so they are for every enforced list.
	internal static List<AlgorithmPreference> MigrateAlgorithmPreferences(IEnumerable<AlgorithmPreference> stored, bool enforced)
	{
		var result = AlgorithmPreference.Sanitize(stored);
		bool appendEnabled = !enforced && result.All(r => r.Enabled);
		foreach (var a in AlgorithmPreference.DefaultOrder)
		{
			if (!result.Any(r => r.Algorithm == a))
				result.Add(new AlgorithmPreference(a, appendEnabled));
		}
		return result;
	}
}
