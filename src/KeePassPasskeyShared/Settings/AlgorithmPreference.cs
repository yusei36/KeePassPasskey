// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using System.Linq;
using System.Runtime.Serialization;
using KeePassPasskeyShared.Passkey;
using Newtonsoft.Json;
using Newtonsoft.Json.Serialization;

namespace KeePassPasskeyShared.Settings;

public sealed class AlgorithmPreference
{
	[JsonProperty("algorithm")]
	[JsonConverter(typeof(PasskeyAlgorithmJsonConverter))]
	public PasskeyAlgorithm Algorithm { get; set; }

	[JsonProperty("enabled")]
	public bool Enabled { get; set; } = true;

	// An algorithm name this build doesn't know leaves Algorithm at 0, which Sanitize drops.
	[OnError]
	internal void OnError(StreamingContext context, ErrorContext errorContext)
	{
		Log.Debug("Algorithm setting kept at its default: " + errorContext.Error.Message);
		errorContext.Handled = true;
	}

	public AlgorithmPreference() { }

	public AlgorithmPreference(PasskeyAlgorithm algorithm, bool enabled = true)
	{
		Algorithm = algorithm;
		Enabled = enabled;
	}

	// ES256 first because CTAP2 requires every authenticator to support it. Further down the less
	// widely read algorithms: ML-DSA (category 3, 5, then 2), then ES384/ES512, which fewer apps read.
	public static IReadOnlyList<PasskeyAlgorithm> DefaultOrder { get; } = new[]
	{
		PasskeyAlgorithm.ES256, PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.RS256,
		PasskeyAlgorithm.MLDSA65, PasskeyAlgorithm.MLDSA87, PasskeyAlgorithm.MLDSA44,
		PasskeyAlgorithm.ES384, PasskeyAlgorithm.ES512,
	};

	public static List<AlgorithmPreference> CreateDefaults() =>
		DefaultOrder.Select(a => new AlgorithmPreference(a)).ToList();

	// Drops unknown and repeated algorithms and falls back to the defaults when nothing is enabled,
	// since that would fail every registration. Adding the algorithms a list lacks is the plugin's
	// SettingsMigration, not this.
	public static List<AlgorithmPreference> Sanitize(IEnumerable<AlgorithmPreference> stored)
	{
		var result = new List<AlgorithmPreference>();
		foreach (var p in stored ?? Enumerable.Empty<AlgorithmPreference>())
		{
			if (p == null || !DefaultOrder.Contains(p.Algorithm) || result.Any(r => r.Algorithm == p.Algorithm))
				continue;
			result.Add(new AlgorithmPreference(p.Algorithm, p.Enabled));
		}
		return result.Any(r => r.Enabled) ? result : CreateDefaults();
	}

	// Each unknown entry goes after the entry it followed, so an unchanged list comes out equal to current.
	public static List<AlgorithmPreference> KeepUnknown(IEnumerable<AlgorithmPreference> edited, IEnumerable<AlgorithmPreference> current)
	{
		var result = edited.Select(p => new AlgorithmPreference(p.Algorithm, p.Enabled)).ToList();
		PasskeyAlgorithm? previous = null;
		foreach (var p in current ?? Enumerable.Empty<AlgorithmPreference>())
		{
			if (p == null || p.Algorithm == 0) continue;
			if (!DefaultOrder.Contains(p.Algorithm) && !result.Any(r => r.Algorithm == p.Algorithm))
			{
				int index = previous == null ? 0 : result.FindIndex(r => r.Algorithm == previous) + 1;
				result.Insert(index, new AlgorithmPreference(p.Algorithm, p.Enabled));
			}
			previous = p.Algorithm;
		}
		return result;
	}
}
