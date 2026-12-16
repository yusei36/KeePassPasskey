// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Generic;
using System.Linq;
using KeePassPasskey.Storage.Migrations;
using KeePassPasskeyShared.Settings;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace KeePassPasskey.Storage;

internal static class SettingsMigration
{
	// In release order, several per release allowed. Never edit one whose final release has shipped: settings stamped with it don't run it again.
	internal static IReadOnlyList<ISettingsMigration> Migrations { get; } = new ISettingsMigration[]
	{
		new NewAlgorithmsMigration(),
	};

	internal sealed class Result
	{
		internal string Json { get; set; }

		internal string Stamp { get; set; }

		internal List<ISettingsMigration> Applied { get; } = new();
	}

	// Writes back only the keys a migration changed, so defaults aren't frozen into storage and a later
	// default change still reaches settings that never set the key.
	internal static Result MigrateStored(string storedJson, string stamp, string ownVersion)
	{
		var result = new Result();
		var own = SettingsVersion.Parse(ownVersion);
		if (own == null) return result;
		var stored = SettingsVersion.Parse(stamp);
		bool raiseStamp = stored == null || own.Value.CompareTo(stored.Value) > 0;

		if (string.IsNullOrEmpty(storedJson))
		{
			if (raiseStamp) result.Stamp = ownVersion;
			return result;
		}

		var raw = SettingsStorage.ParseObject(storedJson);
		if (raw == null) return result;

		var pending = Migrations.Where(m => stored == null || SettingsVersion.Parse(m.Version).Value.CompareTo(stored.Value) > 0).ToList();
		if (pending.Count > 0)
		{
			var settings = raw.ToObject<KeePassPasskeySettings>() ?? new KeePassPasskeySettings();
			var before = JObject.FromObject(settings);
			foreach (var migration in pending)
			{
				migration.Apply(settings);
				result.Applied.Add(migration);
			}
			bool changed = false;
			foreach (var property in JObject.FromObject(settings).Properties())
			{
				if (JToken.DeepEquals(before[property.Name], property.Value)) continue;
				raw[property.Name] = property.Value.DeepClone();
				changed = true;
			}
			if (changed) result.Json = raw.ToString(Formatting.None);
		}

		if (raiseStamp) result.Stamp = ownVersion;
		return result;
	}
}
