// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Globalization;
using Newtonsoft.Json;
using Newtonsoft.Json.Converters;

namespace KeePassPasskeyShared.Settings;

// Defined integers stay readable, enforced JSON uses them. An undefined one (a flag of a newer version) keeps the default through [OnError] instead of reading as None.
public sealed class SettingsEnumConverter : StringEnumConverter
{
	public override object ReadJson(JsonReader reader, Type objectType, object existingValue, JsonSerializer serializer)
	{
		if (reader.TokenType == JsonToken.Integer)
		{
			var type = Nullable.GetUnderlyingType(objectType) ?? objectType;
			long value = Convert.ToInt64(reader.Value, CultureInfo.InvariantCulture);
			if (!IsDefined(type, value))
				throw new JsonSerializationException($"Undefined value {value} for {type.Name}.");
		}
		return base.ReadJson(reader, objectType, existingValue, serializer);
	}

	private static bool IsDefined(Type type, long value)
	{
		if (!type.IsDefined(typeof(FlagsAttribute), false))
			return Enum.IsDefined(type, Enum.ToObject(type, value));
		long all = 0;
		foreach (var defined in Enum.GetValues(type))
			all |= Convert.ToInt64(defined, CultureInfo.InvariantCulture);
		return (value & ~all) == 0;
	}
}
