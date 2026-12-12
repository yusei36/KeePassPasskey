// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using KeePassPasskeyShared.Passkey;
using KeePassPasskeyShared.Settings;
using Newtonsoft.Json;
using Newtonsoft.Json.Converters;
using Newtonsoft.Json.Linq;
using Newtonsoft.Json.Serialization;

namespace KeePassPasskeyShared.Ipc;

// All messages use length-prefixed framing: [4-byte LE uint32 length][UTF-8 JSON]
// Never change a field's meaning in place: add the new shape next to the old one and delete the old
// one once PipeConstants.MinPeerVersion has passed the release that added the new one.

public static class PipeMessageTypes
{
	public const string Ping = "ping";
	public const string GetCredentials = "get_credentials";
	public const string GetDatabases = "get_databases";
	public const string FindMatchingEntries = "find_matching_entries";
	public const string MakeCredential = "make_credential";
	public const string GetAssertion = "get_assertion";
	public const string GetSettings = "get_settings";
	public const string SaveSettings = "save_settings";
	public const string UnlockDatabase = "unlock_database";
}

[JsonConverter(typeof(PipeRequestConverter))]
public abstract class PipeRequestBase
{
	[JsonProperty("type")]
	public abstract string Type { get; }

	// Not checked. Sent because plugins up to 1.8 reject a ping without it.
	[JsonProperty("protocolVersion", NullValueHandling = NullValueHandling.Ignore)]
	public int? ProtocolVersion { get; set; }
}

public sealed class PingRequest : PipeRequestBase
{
	public override string Type => PipeMessageTypes.Ping;

	// No initializer: an absent version must not read as our own.
	[JsonProperty("version")]
	public string Version { get; set; }
}

public sealed class GetCredentialsRequest : PipeRequestBase
{
	public override string Type => PipeMessageTypes.GetCredentials;

	[JsonProperty("rpId", NullValueHandling = NullValueHandling.Ignore)]
	public string RpId { get; set; }

	[JsonProperty("allowCredentials", NullValueHandling = NullValueHandling.Ignore)]
	public List<string> AllowCredentials { get; set; }

	// Negative so that absent, which is what an older provider sends, still means icons.
	[JsonProperty("omitIcons")]
	public bool OmitIcons { get; set; }
}

public sealed class GetDatabasesRequest : PipeRequestBase
{
	public override string Type => PipeMessageTypes.GetDatabases;
}

public sealed class FindMatchingEntriesRequest : PipeRequestBase
{
	public override string Type => PipeMessageTypes.FindMatchingEntries;

	[JsonProperty("rpId")]
	public string RpId { get; set; }
}

public sealed class MakeCredentialRequest : PipeRequestBase
{
	public override string Type => PipeMessageTypes.MakeCredential;

	[JsonProperty("rpId")]
	public string RpId { get; set; }

	[JsonProperty("rpName", NullValueHandling = NullValueHandling.Ignore)]
	public string RpName { get; set; }

	[JsonProperty("userId")]
	public string UserId { get; set; }

	[JsonProperty("userName", NullValueHandling = NullValueHandling.Ignore)]
	public string UserName { get; set; }

	[JsonProperty("userDisplayName", NullValueHandling = NullValueHandling.Ignore)]
	public string UserDisplayName { get; set; }

	[JsonProperty("pubKeyCredParams", NullValueHandling = NullValueHandling.Ignore)]
	public List<int> PubKeyCredParams { get; set; }

	[JsonProperty("excludeCredentials", NullValueHandling = NullValueHandling.Ignore)]
	public List<string> ExcludeCredentials { get; set; }

	[JsonProperty("targetDatabase", NullValueHandling = NullValueHandling.Ignore)]
	public DatabaseInfo TargetDatabase { get; set; }

	[JsonProperty("targetEntry", NullValueHandling = NullValueHandling.Ignore)]
	public EntryTargetInfo TargetEntry { get; set; }
}

public sealed class GetAssertionRequest : PipeRequestBase
{
	public override string Type => PipeMessageTypes.GetAssertion;

	[JsonProperty("rpId")]
	public string RpId { get; set; }

	[JsonProperty("clientDataHash")]
	public string ClientDataHash { get; set; }

	[JsonProperty("allowCredentials", NullValueHandling = NullValueHandling.Ignore)]
	public List<string> AllowCredentials { get; set; }

	[JsonProperty("prfEval", NullValueHandling = NullValueHandling.Ignore)]
	public PrfSaltsDto PrfEval { get; set; }

	[JsonProperty("prfEvalByCredential", NullValueHandling = NullValueHandling.Ignore)]
	public Dictionary<string, PrfSaltsDto> PrfEvalByCredential { get; set; }
}

public sealed class GetSettingsRequest : PipeRequestBase
{
	public override string Type => PipeMessageTypes.GetSettings;
}

public sealed class SaveSettingsRequest : PipeRequestBase
{
	public override string Type => PipeMessageTypes.SaveSettings;

	[JsonProperty("settings")]
	public KeePassPasskeySettings Settings { get; set; }
}

// Asks KeePass to show its unlock prompt for a locked database. The response comes once the prompt
// is closed, or right away with Busy set while KeePass shows another dialog. A plugin predating this
// request answers with an error, which the caller treats as locked.
public sealed class UnlockDatabaseRequest : PipeRequestBase
{
	public override string Type => PipeMessageTypes.UnlockDatabase;

	[JsonProperty("bringToFront")]
	public bool BringToFront { get; set; }
}

[JsonConverter(typeof(TolerantEnumConverter), typeof(SnakeCaseNamingStrategy))]
public enum PingStatus
{
	NotConnected,
	Ready,
	NoDatabase,
	IncompatibleVersion,
	// Never sent: a status from a newer plugin this build doesn't know.
	Unknown,
}

[JsonConverter(typeof(TolerantEnumConverter), typeof(SnakeCaseNamingStrategy))]
public enum PipeErrorCode
{
	DbLocked,
	Duplicate,
	NotFound,
	InternalError,
	UnsupportedAlgorithm,
	IncompatibleVersion,
	// Never sent: an error code from a newer peer this build doesn't know.
	Unknown,
}

public class PipeResponseBase
{
	[JsonProperty("type")]
	public string Type { get; set; }

	[JsonProperty("errorCode", NullValueHandling = NullValueHandling.Ignore)]
	public PipeErrorCode? ErrorCode { get; set; }

	[JsonProperty("errorMessage", NullValueHandling = NullValueHandling.Ignore)]
	public string ErrorMessage { get; set; }
}

public sealed class PingResponse : PipeResponseBase
{
	public PingResponse() { Type = PipeMessageTypes.Ping; }

	[JsonProperty("status", NullValueHandling = NullValueHandling.Ignore)]
	public PingStatus? Status { get; set; }

	[JsonProperty("protocolVersion")]
	public int ProtocolVersion { get; set; }

	[JsonProperty("version")]
	public string Version { get; set; }

	/// <summary>Folder the plugin DLL was loaded from, so the app can offer to install/update it there.</summary>
	[JsonProperty("pluginPath", NullValueHandling = NullValueHandling.Ignore)]
	public string PluginPath { get; set; }
}

public sealed class GetCredentialsResponse : PipeResponseBase
{
	public GetCredentialsResponse() { Type = PipeMessageTypes.GetCredentials; }

	[JsonProperty("credentials")]
	public List<CredentialInfo> Credentials { get; set; }
}

public sealed class GetDatabasesResponse : PipeResponseBase
{
	public GetDatabasesResponse() { Type = PipeMessageTypes.GetDatabases; }

	[JsonProperty("databases")]
	public List<DatabaseInfo> Databases { get; set; }
}

public sealed class FindMatchingEntriesResponse : PipeResponseBase
{
	public FindMatchingEntriesResponse() { Type = PipeMessageTypes.FindMatchingEntries; }

	[JsonProperty("entries")]
	public List<EntryMatchInfo> Entries { get; set; }
}

public sealed class MakeCredentialResponse : PipeResponseBase
{
	public MakeCredentialResponse() { Type = PipeMessageTypes.MakeCredential; }

	[JsonProperty("credentialId")]
	public string CredentialId { get; set; }

	[JsonProperty("coseKey", NullValueHandling = NullValueHandling.Ignore)]
	public string CoseKey { get; set; }

	[JsonProperty("backupEligible")]
	public bool BackupEligible { get; set; } = true;

	[JsonProperty("backupState")]
	public bool BackupState { get; set; } = true;

	[JsonProperty("prfEnabled", NullValueHandling = NullValueHandling.Ignore)]
	public bool? PrfEnabled { get; set; }
}

public sealed class GetAssertionResponse : PipeResponseBase
{
	public GetAssertionResponse() { Type = PipeMessageTypes.GetAssertion; }

	[JsonProperty("credentialId")]
	public string CredentialId { get; set; }

	[JsonProperty("authenticatorData")]
	public string AuthenticatorData { get; set; }

	[JsonProperty("signature")]
	public string Signature { get; set; }

	[JsonProperty("userHandle")]
	public string UserHandle { get; set; }

	[JsonProperty("userName")]
	public string UserName { get; set; }

	[JsonProperty("userDisplayName")]
	public string UserDisplayName { get; set; }

	[JsonProperty("prfOutput1", NullValueHandling = NullValueHandling.Ignore)]
	public string PrfOutput1 { get; set; }

	[JsonProperty("prfOutput2", NullValueHandling = NullValueHandling.Ignore)]
	public string PrfOutput2 { get; set; }
}

public sealed class GetSettingsResponse : PipeResponseBase
{
	public GetSettingsResponse() { Type = PipeMessageTypes.GetSettings; }

	[JsonProperty("settings")]
	public KeePassPasskeySettings Settings { get; set; }

	[JsonProperty("settingsEnforced")]
	public bool SettingsEnforced { get; set; }
}

public sealed class SaveSettingsResponse : PipeResponseBase
{
	public SaveSettingsResponse() { Type = PipeMessageTypes.SaveSettings; }
}

public sealed class UnlockDatabaseResponse : PipeResponseBase
{
	public UnlockDatabaseResponse() { Type = PipeMessageTypes.UnlockDatabase; }

	[JsonProperty("unlocked")]
	public bool Unlocked { get; set; }

	/// <summary>
	/// KeePass shows a dialog, possibly its own key prompt opened by the user, so no prompt was opened.
	/// Ask again once it may have closed.
	/// </summary>
	[JsonProperty("busy")]
	public bool Busy { get; set; }
}

public sealed class CredentialInfo
{
	[JsonProperty("credentialId")]
	public string CredentialId { get; set; }

	[JsonProperty("rpId")]
	public string RpId { get; set; }

	[JsonProperty("userHandle")]
	public string UserHandle { get; set; }

	[JsonProperty("userName")]
	public string UserName { get; set; }

	[JsonProperty("title")]
	public string Title { get; set; }

	[JsonProperty("databaseName", NullValueHandling = NullValueHandling.Ignore)]
	public string DatabaseName { get; set; }

	// Base64 PNG of the KeePass entry icon.
	[JsonProperty("icon", NullValueHandling = NullValueHandling.Ignore)]
	public string Icon { get; set; }
}

public sealed class DatabaseInfo
{
	[JsonProperty("id")]
	public string Id { get; set; }

	[JsonProperty("name")]
	public string Name { get; set; }
}

// A candidate existing entry a passkey may be saved onto (matched by RP id or URL host).
public sealed class EntryMatchInfo
{
	[JsonProperty("entryUuid")]
	public string EntryUuid { get; set; }

	[JsonProperty("databaseId")]
	public string DatabaseId { get; set; }

	[JsonProperty("databaseName")]
	public string DatabaseName { get; set; }

	[JsonProperty("title")]
	public string Title { get; set; }

	[JsonProperty("hasPasskey")]
	public bool HasPasskey { get; set; }

	[JsonProperty("isSelected")]
	public bool IsSelected { get; set; }

	[JsonProperty("userName")]
	public string UserName { get; set; }

	// Base64 PNG of the KeePass entry icon.
	[JsonProperty("icon", NullValueHandling = NullValueHandling.Ignore)]
	public string Icon { get; set; }
}

// Identifies the existing entry a passkey should be written onto.
public sealed class EntryTargetInfo
{
	[JsonProperty("entryUuid")]
	public string EntryUuid { get; set; }

	[JsonProperty("databaseId")]
	public string DatabaseId { get; set; }
}

public sealed class PrfSaltsDto
{
	[JsonProperty("salt1", NullValueHandling = NullValueHandling.Ignore)]
	public string Salt1 { get; set; }

	[JsonProperty("salt2", NullValueHandling = NullValueHandling.Ignore)]
	public string Salt2 { get; set; }

	[JsonProperty("invalid", DefaultValueHandling = DefaultValueHandling.Ignore)]
	public bool Invalid { get; set; }

	public static PrfSaltsDto From(PrfSalts salts)
	{
		if (salts == null) return null;
		if (!salts.IsValid) return new PrfSaltsDto { Invalid = true };
		return new PrfSaltsDto
		{
			Salt1 = Base64Url.Encode(salts.First),
			Salt2 = salts.Second != null ? Base64Url.Encode(salts.Second) : null,
		};
	}

	public PrfSalts ToSalts()
	{
		if (Invalid || Salt1 == null) return PrfSalts.Invalid;
		try
		{
			return PrfSalts.Create(Base64Url.Decode(Salt1), Salt2 != null ? Base64Url.Decode(Salt2) : null);
		}
		catch (FormatException)
		{
			return PrfSalts.Invalid;
		}
	}
}


internal sealed class PipeRequestConverter : JsonConverter
{
	public override bool CanConvert(Type objectType) => objectType == typeof(PipeRequestBase);
	public override bool CanWrite => false;

	public override object ReadJson(JsonReader reader, Type objectType, object existingValue, JsonSerializer serializer)
	{
		var jobj = JObject.Load(reader);
		string type = (string)jobj["type"];
		PipeRequestBase result = type switch
		{
			PipeMessageTypes.Ping => new PingRequest(),
			PipeMessageTypes.GetCredentials => new GetCredentialsRequest(),
			PipeMessageTypes.GetDatabases => new GetDatabasesRequest(),
			PipeMessageTypes.FindMatchingEntries => new FindMatchingEntriesRequest(),
			PipeMessageTypes.MakeCredential => new MakeCredentialRequest(),
			PipeMessageTypes.GetAssertion => new GetAssertionRequest(),
			PipeMessageTypes.GetSettings => new GetSettingsRequest(),
			PipeMessageTypes.SaveSettings => new SaveSettingsRequest(),
			PipeMessageTypes.UnlockDatabase => new UnlockDatabaseRequest(),
			_ => throw new JsonSerializationException($"Unknown request type: {type}")
		};
		serializer.Populate(jobj.CreateReader(), result);
		return result;
	}

	public override void WriteJson(JsonWriter writer, object value, JsonSerializer serializer)
		=> throw new NotSupportedException();
}
