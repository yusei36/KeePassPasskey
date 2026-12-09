// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using Newtonsoft.Json;
using Newtonsoft.Json.Converters;

namespace KeePassPasskeyShared.Passkey;

/// <summary>
/// Writes ES256, EdDSA and RS256 by name and every newer algorithm as its COSE id; reads both. The
/// settings cross the pipe between the provider and the plugin, which update separately (the Store
/// updates the provider on its own). Builds up to 1.8.0 only know those three names and throw on any
/// other, failing the whole settings request, but read any number, and their Normalize drops ids they
/// don't know.
/// </summary>
public sealed class PasskeyAlgorithmJsonConverter : StringEnumConverter
{
	public override void WriteJson(JsonWriter writer, object value, JsonSerializer serializer)
	{
		if (value is PasskeyAlgorithm.ES256 or PasskeyAlgorithm.EdDSA or PasskeyAlgorithm.RS256)
			base.WriteJson(writer, value, serializer);
		else if (value == null)
			writer.WriteNull();
		else
			writer.WriteValue((int)(PasskeyAlgorithm)value);
	}
}
