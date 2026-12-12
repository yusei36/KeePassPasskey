// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using Newtonsoft.Json;
using Newtonsoft.Json.Converters;

namespace KeePassPasskeyShared.Ipc;

// Only JSON null reads as null: for an error code null means success.
public sealed class TolerantEnumConverter : StringEnumConverter
{
	public TolerantEnumConverter(Type namingStrategyType) : base(namingStrategyType) { }

	public override object ReadJson(JsonReader reader, Type objectType, object existingValue, JsonSerializer serializer)
	{
		var enumType = Nullable.GetUnderlyingType(objectType) ?? objectType;
		var unknown = Enum.Parse(enumType, "Unknown");
		if (reader.TokenType == JsonToken.Null) return objectType == enumType ? unknown : null;
		if (reader.TokenType is JsonToken.StartObject or JsonToken.StartArray)
		{
			reader.Skip();
			return unknown;
		}
		try
		{
			var value = base.ReadJson(reader, objectType, existingValue, serializer);
			return value != null && Enum.IsDefined(enumType, value) ? value : unknown;
		}
		catch (JsonSerializationException)
		{
			return unknown;
		}
	}
}
