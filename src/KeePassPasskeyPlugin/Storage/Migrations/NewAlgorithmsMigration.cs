// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using System.Linq;
using KeePassPasskeyShared.Passkey;
using KeePassPasskeyShared.Settings;

namespace KeePassPasskey.Storage.Migrations;

internal sealed class NewAlgorithmsMigration : ISettingsMigration
{
	private static readonly PasskeyAlgorithm[] DefaultOrderBefore2_0 =
	{
		PasskeyAlgorithm.ES256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.RS256,
	};

	private static readonly PasskeyAlgorithm[] DefaultOrder2_0 =
	{
		PasskeyAlgorithm.MLDSA87, PasskeyAlgorithm.MLDSA65, PasskeyAlgorithm.MLDSA44,
		PasskeyAlgorithm.ES512, PasskeyAlgorithm.ES384,
		PasskeyAlgorithm.RS256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.ES256,
	};

	public string Version => "2.0.0";

	public string Description => "Moves an untouched algorithm list to the new default order and appends the algorithms a list saved before 2.0 lacks";

	public void Apply(KeePassPasskeySettings settings)
	{
		var stored = settings.AlgorithmPreferences ?? new List<AlgorithmPreference>();
		settings.AlgorithmPreferences = IsUntouchedDefaultBefore2_0(stored)
			? DefaultOrder2_0.Select(a => new AlgorithmPreference(a, true)).ToList()
			: AppendMissing(KeepUnknown(Repair(stored), stored));
	}

	private static bool IsUntouchedDefaultBefore2_0(List<AlgorithmPreference> stored) =>
		stored.Count == DefaultOrderBefore2_0.Length
		&& stored.All(p => p != null && p.Enabled)
		&& stored.Select(p => p.Algorithm).SequenceEqual(DefaultOrderBefore2_0);

	// Drops repeated entries and the ones 2.0 doesn't know, with nothing on the 2.0 defaults take over.
	private static List<AlgorithmPreference> Repair(List<AlgorithmPreference> stored)
	{
		var result = new List<AlgorithmPreference>();
		foreach (var p in stored)
		{
			if (p == null || !DefaultOrder2_0.Contains(p.Algorithm) || result.Any(r => r.Algorithm == p.Algorithm))
				continue;
			result.Add(new AlgorithmPreference(p.Algorithm, p.Enabled));
		}
		return result.Any(r => r.Enabled) ? result : DefaultOrder2_0.Select(a => new AlgorithmPreference(a, true)).ToList();
	}

	// Written back, so an algorithm of a newer or branch build must survive, after the entry it followed.
	private static List<AlgorithmPreference> KeepUnknown(List<AlgorithmPreference> repaired, List<AlgorithmPreference> stored)
	{
		var result = repaired;
		PasskeyAlgorithm? previous = null;
		foreach (var p in stored)
		{
			if (p == null || p.Algorithm == 0) continue;
			if (!DefaultOrder2_0.Contains(p.Algorithm) && !result.Any(r => r.Algorithm == p.Algorithm))
			{
				int index = previous == null ? 0 : result.FindIndex(r => r.Algorithm == previous) + 1;
				result.Insert(index, new AlgorithmPreference(p.Algorithm, p.Enabled));
			}
			previous = p.Algorithm;
		}
		return result;
	}

	// On while every listed algorithm is on: once the user has turned one off, the list is a restriction.
	private static List<AlgorithmPreference> AppendMissing(List<AlgorithmPreference> list)
	{
		bool enabled = list.All(p => p.Enabled);
		foreach (var algorithm in DefaultOrder2_0)
		{
			if (!list.Any(p => p.Algorithm == algorithm))
				list.Add(new AlgorithmPreference(algorithm, enabled));
		}
		return list;
	}
}
