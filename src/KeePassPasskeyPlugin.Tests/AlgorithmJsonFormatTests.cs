// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using KeePassPasskeyShared.Passkey;
using KeePassPasskeyShared.Settings;
using Newtonsoft.Json;
using Newtonsoft.Json.Converters;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

// Settings travel over a pipe between separately updated processes, so the algorithm list must stay
// readable by builds up to 1.8.0, which only know ES256, EdDSA and RS256.
public class AlgorithmJsonFormatTests
{
	private const string DefaultListJson =
		"\"algorithmPreferences\":[" +
		"{\"algorithm\":\"ES256\",\"enabled\":true},{\"algorithm\":\"EdDSA\",\"enabled\":true},{\"algorithm\":\"RS256\",\"enabled\":true}," +
		"{\"algorithm\":-49,\"enabled\":true},{\"algorithm\":-50,\"enabled\":true},{\"algorithm\":-48,\"enabled\":true}," +
		"{\"algorithm\":-35,\"enabled\":true},{\"algorithm\":-36,\"enabled\":true}]";

	// The three algorithms older builds know keep their names; the newer ones are COSE ids.
	[Fact]
	public void Settings_DefaultsWriteNewAlgorithmsAsCoseNumbers()
	{
		string json = JsonConvert.SerializeObject(new KeePassPasskeySettings());
		Assert.Contains(DefaultListJson, json);
		Assert.DoesNotContain("MLDSA", json);
		Assert.DoesNotContain("ML-DSA", json);
	}

	[Fact]
	public void Settings_DefaultsRoundTripKeepOrderAndEnabled()
	{
		string json = JsonConvert.SerializeObject(new KeePassPasskeySettings());
		var back = JsonConvert.DeserializeObject<KeePassPasskeySettings>(json)!;
		Assert.Equal(AlgorithmPreference.DefaultOrder, back.AlgorithmPreferences.ConvertAll(p => p.Algorithm));
		Assert.All(back.AlgorithmPreferences, p => Assert.True(p.Enabled));
	}

	[Fact]
	public void Settings_CustomListRoundTripsKeepOrderAndEnabled()
	{
		var settings = new KeePassPasskeySettings
		{
			AlgorithmPreferences = new List<AlgorithmPreference>
			{
				new(PasskeyAlgorithm.MLDSA44, true), new(PasskeyAlgorithm.RS256, false), new(PasskeyAlgorithm.ES256, true),
				new(PasskeyAlgorithm.MLDSA65, false), new(PasskeyAlgorithm.EdDSA, true), new(PasskeyAlgorithm.MLDSA87, true),
			},
		};
		var back = JsonConvert.DeserializeObject<KeePassPasskeySettings>(JsonConvert.SerializeObject(settings))!;
		Assert.Equal(settings.AlgorithmPreferences.ConvertAll(p => p.Algorithm), back.AlgorithmPreferences.ConvertAll(p => p.Algorithm));
		Assert.Equal(settings.AlgorithmPreferences.ConvertAll(p => p.Enabled), back.AlgorithmPreferences.ConvertAll(p => p.Enabled));
	}

	// The three algorithms of builds up to 1.8.0 are written by name, as those builds wrote them.
	[Theory]
	[InlineData(PasskeyAlgorithm.ES256, "\"ES256\"")]
	[InlineData(PasskeyAlgorithm.EdDSA, "\"EdDSA\"")]
	[InlineData(PasskeyAlgorithm.RS256, "\"RS256\"")]
	public void Preference_WritesClassicAlgorithmByName(PasskeyAlgorithm algorithm, string jsonValue)
	{
		Assert.Equal($"{{\"algorithm\":{jsonValue},\"enabled\":false}}",
			JsonConvert.SerializeObject(new AlgorithmPreference(algorithm, false)));
	}

	// Anything newer is written as its COSE id, which older builds read and then drop.
	[Theory]
	[InlineData(PasskeyAlgorithm.MLDSA44, -48)]
	[InlineData(PasskeyAlgorithm.MLDSA65, -49)]
	[InlineData(PasskeyAlgorithm.MLDSA87, -50)]
	[InlineData(PasskeyAlgorithm.ES384, -35)]
	[InlineData(PasskeyAlgorithm.ES512, -36)]
	public void Preference_WritesNewAlgorithmAsCoseNumber(PasskeyAlgorithm algorithm, int coseId)
	{
		Assert.Equal($"{{\"algorithm\":{coseId},\"enabled\":false}}",
			JsonConvert.SerializeObject(new AlgorithmPreference(algorithm, false)));
	}

	// Names are still read: settings saved by older builds, and hand-written enforced JSON, use them.
	[Theory]
	[InlineData("\"ES256\"", PasskeyAlgorithm.ES256)]
	[InlineData("\"EdDSA\"", PasskeyAlgorithm.EdDSA)]
	[InlineData("\"RS256\"", PasskeyAlgorithm.RS256)]
	[InlineData("\"MLDSA44\"", PasskeyAlgorithm.MLDSA44)]
	[InlineData("\"MLDSA65\"", PasskeyAlgorithm.MLDSA65)]
	[InlineData("\"MLDSA87\"", PasskeyAlgorithm.MLDSA87)]
	[InlineData("-7", PasskeyAlgorithm.ES256)]
	[InlineData("-257", PasskeyAlgorithm.RS256)]
	[InlineData("-49", PasskeyAlgorithm.MLDSA65)]
	public void Preference_ReadsNameOrNumber(string jsonValue, PasskeyAlgorithm expected)
	{
		var p = JsonConvert.DeserializeObject<AlgorithmPreference>($"{{\"algorithm\":{jsonValue},\"enabled\":false}}")!;
		Assert.Equal(expected, p.Algorithm);
		Assert.False(p.Enabled);
	}

	[Fact]
	public void Settings_ReadsAlgorithmNames()
	{
		const string json =
			"{\"algorithmPreferences\":[{\"algorithm\":\"ES256\",\"enabled\":true},{\"algorithm\":\"MLDSA65\",\"enabled\":false}]}";
		var settings = JsonConvert.DeserializeObject<KeePassPasskeySettings>(json)!;
		Assert.Equal(new[] { PasskeyAlgorithm.ES256, PasskeyAlgorithm.MLDSA65 }, settings.AlgorithmPreferences.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { true, false }, settings.AlgorithmPreferences.ConvertAll(p => p.Enabled));
	}

	// What an older build reads: it must not throw, and ML-DSA arrives as an unknown value its Normalize drops.
	[Fact]
	public void OlderBuild_ReadsNewDefaultsWithoutThrowing()
	{
		string json = JsonConvert.SerializeObject(new KeePassPasskeySettings());
		var old = JsonConvert.DeserializeObject<OldSettings>(json)!;
		var algorithms = old.AlgorithmPreferences.ConvertAll(p => p.Algorithm);
		Assert.Equal(8, algorithms.Count);
		Assert.Equal(new[] { OldAlgorithm.ES256, OldAlgorithm.EdDSA, OldAlgorithm.RS256 }, algorithms.GetRange(0, 3));
		Assert.Equal(new[] { -49, -50, -48, -35, -36 }, algorithms.GetRange(3, 5).ConvertAll(a => (int)a));
		Assert.All(algorithms.GetRange(3, 5), a => Assert.False(Enum.IsDefined(typeof(OldAlgorithm), a)));
		Assert.All(old.AlgorithmPreferences, p => Assert.True(p.Enabled));
	}

	// What a newer build reads from an older one: the names it writes.
	[Fact]
	public void Settings_ReadsJsonFromOlderBuild()
	{
		var old = new OldSettings
		{
			AlgorithmPreferences = new List<OldPreference>
			{
				new() { Algorithm = OldAlgorithm.EdDSA, Enabled = true },
				new() { Algorithm = OldAlgorithm.RS256, Enabled = false },
				new() { Algorithm = OldAlgorithm.ES256, Enabled = true },
			},
		};
		var settings = JsonConvert.DeserializeObject<KeePassPasskeySettings>(JsonConvert.SerializeObject(old))!;
		Assert.Equal(new[] { PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.RS256, PasskeyAlgorithm.ES256 }, settings.AlgorithmPreferences.ConvertAll(p => p.Algorithm));
		Assert.Equal(new[] { true, false, true }, settings.AlgorithmPreferences.ConvertAll(p => p.Enabled));
	}

	// The shape of the settings in builds up to 1.8.0.
	private enum OldAlgorithm
	{
		ES256 = -7,
		EdDSA = -8,
		RS256 = -257,
	}

	private sealed class OldPreference
	{
		[JsonProperty("algorithm")]
		[JsonConverter(typeof(StringEnumConverter))]
		public OldAlgorithm Algorithm { get; set; }

		[JsonProperty("enabled")]
		public bool Enabled { get; set; } = true;
	}

	private sealed class OldSettings
	{
		[JsonProperty("algorithmPreferences")]
		public List<OldPreference> AlgorithmPreferences { get; set; } = new();
	}
}
