// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.Xml;
using KeePass.App.Configuration;
using KeePass.Plugins;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Settings;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace KeePassPasskey.Storage;

internal sealed class SettingsStorage
{
	private const string ConfigKey = "KeePassPasskey.Settings";

	// Kept out of KeePassPasskeySettings on purpose: this is state, not a setting, and the settings
	// object is compared wholesale to drive the app's unsaved-changes prompt.
	private const string SkippedPluginVersionKey = "KeePassPasskey.SkippedPluginVersion";

	// The plugin version the stored settings are migrated to, kept out of the settings for the same
	// reason and because a 1.x plugin drops unknown keys when it saves.
	private const string SettingsVersionKey = "KeePassPasskey.SettingsVersion";

	internal const string CheckForPluginUpdatesKey = "checkForPluginUpdates";

	private readonly AceCustomConfig _customConfig;

	// KeePass merges this into the custom config at startup, but a save in this session would
	// overwrite it there, so the enforced value is kept and read from here instead.
	private readonly string _enforcedJson;

	// Load runs on every request, so an unreadable value is logged once.
	private static string _lastUnreadable;

	internal SettingsStorage(IPluginHost host)
	{
		_customConfig = host.CustomConfig;
		_enforcedJson = FindEnforcedValue(AppConfigSerializer.EnforcedConfigXml, ConfigKey);
	}

	/// <summary>KeePass.config.enforced.xml sets the settings: saves are stored but have no effect.</summary>
	internal bool IsEnforced => _enforcedJson != null;

	internal KeePassPasskeySettings Load() =>
		_enforcedJson != null ? ParseEnforced(_enforcedJson) : ParseStored(_customConfig.GetString(ConfigKey, null));

	internal static KeePassPasskeySettings ParseStored(string json) =>
		Parse(json, () => new KeePassPasskeySettings());

	// A managed install disallows AAGUID spoofing unless the enforced JSON allows it explicitly.
	internal static KeePassPasskeySettings ParseEnforced(string json) =>
		Parse(json, () => new KeePassPasskeySettings { AllowAaguidSpoofing = false });

	// Parsed to a JObject first: [OnError] would otherwise accept truncated JSON as a partial object.
	private static KeePassPasskeySettings Parse(string json, Func<KeePassPasskeySettings> defaults)
	{
		if (string.IsNullOrEmpty(json)) return defaults();
		var raw = ParseObject(json);
		if (raw == null)
		{
			LogUnreadable(json, "not a JSON object");
			return defaults();
		}
		try
		{
			var settings = defaults();
			using var reader = raw.CreateReader();
			JsonSerializer.CreateDefault().Populate(reader, settings);
			return settings;
		}
		catch (Exception ex)
		{
			LogUnreadable(json, ex.Message);
			return defaults();
		}
	}

	private static void LogUnreadable(string json, string reason)
	{
		// The first Load runs before the log is configured, and that one must not use up the warning.
		if (json == _lastUnreadable || Log.LogFilePath == null) return;
		_lastUnreadable = json;
		Log.Warn("Stored settings are unreadable, using the defaults: " + reason);
	}

	internal void Merge(JObject changes) =>
		_customConfig.SetString(ConfigKey, MergeJson(_customConfig.GetString(ConfigKey, null), changes));

	internal static string MergeJson(string storedJson, JObject changes)
	{
		var stored = ParseObject(storedJson) ?? new JObject();
		foreach (var property in changes.Properties())
			stored[property.Name] = property.Value.DeepClone();
		return stored.ToString(Newtonsoft.Json.Formatting.None);
	}

	internal static JObject ParseObject(string json)
	{
		if (string.IsNullOrEmpty(json)) return null;
		try
		{
			using var reader = new JsonTextReader(new StringReader(json)) { DateParseHandling = DateParseHandling.None };
			return JToken.ReadFrom(reader) as JObject;
		}
		catch (JsonException)
		{
			return null;
		}
	}

	// Skipped while enforced: KeePass has merged the enforced value into the custom config, so the
	// user's own settings aren't readable, and writing would land on the enforced value.
	internal void MigrateOnStartup()
	{
		if (IsEnforced) return;
		var result = SettingsMigration.MigrateStored(
			_customConfig.GetString(ConfigKey, null), _customConfig.GetString(SettingsVersionKey, null), PipeConstants.Version);
		foreach (var migration in result.Applied)
			Log.Info($"Settings migration {migration.Version}: {migration.Description}");
		if (result.Json != null) _customConfig.SetString(ConfigKey, result.Json);
		if (result.Stamp != null) _customConfig.SetString(SettingsVersionKey, result.Stamp);
	}

	internal string LoadSkippedPluginVersion() => _customConfig.GetString(SkippedPluginVersionKey, null);

	internal void SaveSkippedPluginVersion(string version) =>
		_customConfig.SetString(SkippedPluginVersionKey, version);

	internal static string FindEnforcedValue(XmlDocument enforced, string key)
	{
		XmlNodeList items = enforced?.SelectNodes("/Configuration/Custom/Item");
		if (items == null) return null;

		foreach (XmlNode item in items)
		{
			if (item["Key"]?.InnerText != key) continue;
			// Removes the user's item rather than setting one.
			if (item.Attributes?["MergeNodeMode"]?.Value == "Remove") return null;
			return item["Value"]?.InnerText;
		}
		return null;
	}
}
