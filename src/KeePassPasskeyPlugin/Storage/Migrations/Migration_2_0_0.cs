// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Linq;
using KeePassPasskeyShared.Settings;

namespace KeePassPasskey.Storage.Migrations;

// Final content follows the algorithm decisions in #77 before the 2.0 release.
internal sealed class Migration_2_0_0 : ISettingsMigration
{
	public string Version => "2.0.0";

	public string Description => "Appends the algorithms a list saved before 2.0 lacks";

	public void Apply(KeePassPasskeySettings settings) => AppendMissingAlgorithms(settings);

	// On while every listed algorithm is on: once the user has turned one off, the list is a restriction.
	private static void AppendMissingAlgorithms(KeePassPasskeySettings settings)
	{
		// Written back, so an algorithm of a newer or branch build must survive it.
		var list = AlgorithmPreference.KeepUnknown(AlgorithmPreference.Sanitize(settings.AlgorithmPreferences), settings.AlgorithmPreferences);
		bool enabled = list.All(p => p.Enabled);
		foreach (var algorithm in AlgorithmPreference.DefaultOrder)
		{
			if (!list.Any(p => p.Algorithm == algorithm))
				list.Add(new AlgorithmPreference(algorithm, enabled));
		}
		settings.AlgorithmPreferences = list;
	}
}
