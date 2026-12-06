// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace KeePassPasskeyShared;

/// <summary>
/// How values reach the logs. Secrets: length only, in every build. Ids and personal data: in full in
/// Debug builds; in Release, ids as a short hash (comparable across logs) and personal data as its length.
/// </summary>
public static class LogRedaction
{
#if DEBUG
	private const bool Full = true;
#else
	private const bool Full = false;
#endif

	private enum Kind { Plain, Id, Personal, Secret }

	private static readonly Dictionary<string, Kind> Fields = new(StringComparer.Ordinal)
	{
		["type"] = Kind.Plain, ["protocolVersion"] = Kind.Plain, ["version"] = Kind.Plain,
		["rpId"] = Kind.Plain, ["rpName"] = Kind.Plain, ["errorCode"] = Kind.Plain,
		["errorMessage"] = Kind.Plain, ["status"] = Kind.Plain, ["settings"] = Kind.Plain,

		["credentialId"] = Kind.Id, ["userId"] = Kind.Id, ["userHandle"] = Kind.Id, ["id"] = Kind.Id,
		["databaseId"] = Kind.Id, ["entryUuid"] = Kind.Id,
		["allowCredentials"] = Kind.Id, ["excludeCredentials"] = Kind.Id,

		["userName"] = Kind.Personal, ["userDisplayName"] = Kind.Personal, ["title"] = Kind.Personal,
		["name"] = Kind.Personal, ["databaseName"] = Kind.Personal, ["pluginPath"] = Kind.Personal,
	};

	// Fields whose keys are credential ids.
	private static readonly HashSet<string> KeyedById = new(StringComparer.Ordinal) { "prfEvalByCredential" };

	public static string Bytes(int length) => $"[{length}]";

	public static string Text(string value) => Text(value, Full);

	public static string Id(string value) => Id(value, Full);

	public static string Id(byte[] value) => value == null ? "<null>" : Id(Base64Url.Encode(value), Full);

	public static string Json(string json) => Json(json, Full);

	internal static string Text(string value, bool full) =>
		value == null ? "<null>" : value.Length == 0 ? "<empty>" : full ? value : $"<redacted,len={value.Length}>";

#pragma warning disable CA1850 // SHA256.HashData is net5+; this project also targets net48.
	internal static string Id(string value, bool full)
	{
		if (value == null) return "<null>";
		if (value.Length == 0) return "<empty>";
		if (full) return value;
		using var sha = SHA256.Create();
		byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(value));
		return "#" + string.Concat(hash.Take(4).Select(b => b.ToString("x2", CultureInfo.InvariantCulture)));
	}
#pragma warning restore CA1850

	internal static string Json(string json, bool full)
	{
		try
		{
			var message = JToken.Parse(json);
			Redact(message, Kind.Secret, full);
			return message.ToString(Formatting.None);
		}
		catch (JsonException)
		{
			return $"<unreadable,len={json.Length}>";
		}
	}

	// Objects classify each field by its name, arrays and values take the kind of the field holding them.
	// A field not listed is treated as a secret.
	private static void Redact(JToken token, Kind kind, bool full)
	{
		switch (token)
		{
			case JObject obj:
				foreach (var property in obj.Properties().ToList())
				{
					Kind fieldKind = Fields.TryGetValue(property.Name, out var k) ? k : Kind.Secret;
					if (fieldKind == Kind.Plain) continue;
					if (KeyedById.Contains(property.Name) && property.Value is JObject entries)
						property.Value = new JObject(entries.Properties().Select(e =>
						{
							Redact(e.Value, Kind.Secret, full);
							return new JProperty(Id(e.Name, full), e.Value);
						}));
					else
						Redact(property.Value, fieldKind, full);
				}
				break;
			case JArray array:
				foreach (var item in array) Redact(item, kind, full);
				break;
			case JValue { Type: JTokenType.String } value:
				string text = (string)value.Value;
				value.Value = kind switch
				{
					Kind.Id => Id(text, full),
					Kind.Personal => Text(text, full),
					_ => Text(text, full: false),
				};
				break;
		}
	}
}
