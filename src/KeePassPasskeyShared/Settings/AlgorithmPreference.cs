// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using System.Linq;
using KeePassPasskeyShared.Passkey;
using Newtonsoft.Json;

namespace KeePassPasskeyShared.Settings;

public sealed class AlgorithmPreference
{
	[JsonProperty("algorithm")]
	[JsonConverter(typeof(PasskeyAlgorithmJsonConverter))]
	public PasskeyAlgorithm Algorithm { get; set; }

	[JsonProperty("enabled")]
	public bool Enabled { get; set; } = true;

	public AlgorithmPreference() { }

	public AlgorithmPreference(PasskeyAlgorithm algorithm, bool enabled = true)
	{
		Algorithm = algorithm;
		Enabled = enabled;
	}

	// ES256 first because CTAP2 requires every authenticator to support it; RS256 after the other
	// classic ones as the weakest. ML-DSA last: KeePassXC cannot read ML-DSA keys, so it is only used
	// when a website offers none of the others. Among them ML-DSA-65 (NIST category 3) first, then
	// ML-DSA-87 (category 5), then ML-DSA-44 (category 2).
	public static IReadOnlyList<PasskeyAlgorithm> DefaultOrder { get; } = new[]
	{
		PasskeyAlgorithm.ES256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.RS256,
		PasskeyAlgorithm.MLDSA65, PasskeyAlgorithm.MLDSA87, PasskeyAlgorithm.MLDSA44,
	};

	public static List<AlgorithmPreference> CreateDefaults() =>
		DefaultOrder.Select(a => new AlgorithmPreference(a)).ToList();

	// Repairs a stored list: drops unknown and repeated algorithms, appends supported ones it lacks,
	// and falls back to the defaults when nothing is enabled, since that would fail every registration.
	// The appended ones (added by a later version) are on only when nothing in the list is switched
	// off. Once the user has turned an algorithm off, the list is a restriction, so they are added off,
	// and so they are for every enforced list.
	public static List<AlgorithmPreference> Normalize(IEnumerable<AlgorithmPreference> stored, bool enforced = false)
	{
		var result = new List<AlgorithmPreference>();
		foreach (var p in stored ?? Enumerable.Empty<AlgorithmPreference>())
		{
			if (p == null || !DefaultOrder.Contains(p.Algorithm) || result.Any(r => r.Algorithm == p.Algorithm))
				continue;
			result.Add(new AlgorithmPreference(p.Algorithm, p.Enabled));
		}
		bool appendEnabled = !enforced && result.All(r => r.Enabled);
		foreach (var a in DefaultOrder)
		{
			if (!result.Any(r => r.Algorithm == a))
				result.Add(new AlgorithmPreference(a, appendEnabled));
		}
		return result.Any(r => r.Enabled) ? result : CreateDefaults();
	}
}
