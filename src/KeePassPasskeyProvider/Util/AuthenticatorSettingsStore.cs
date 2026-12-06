// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics.CodeAnalysis;
using KeePassPasskeyShared;
using Newtonsoft.Json;

namespace KeePassPasskeyProvider.Util;

/// <summary>
/// Device-local store for the authenticator identity that is registered with the Windows
/// passkey platform. Kept out of the KeePass database on purpose: it describes this machine's
/// authenticator registration and must be readable at registration time even when KeePass is
/// closed, so syncing it through the shared password database would be surprising.
/// </summary>
internal sealed class AuthenticatorSettingsStore
{
	private static readonly string FilePath = Path.Combine(AppPaths.SettingsDir, "AuthenticatorSettings.json");

	/// <summary>Spoofed AAGUID as a GUID string, or null/empty to use the built-in default.</summary>
	[JsonProperty("spoofAaguid")]
	public string? SpoofAaguid { get; set; }

	/// <summary>
	/// Fingerprint of the details last pushed to Windows (name, logos, authenticatorGetInfo), so a
	/// version that changes them (e.g. new algorithms) can push them again. Null when unknown.
	/// </summary>
	[JsonProperty("registeredDetailsFingerprint")]
	public string? RegisteredDetailsFingerprint { get; set; }

	[JsonProperty("prfNoticeShown")]
	public bool PrfNoticeShown { get; set; }

	/// <summary>Loads the store, applies a change and saves it, keeping the fields the change does not touch.</summary>
	public static void Update(Action<AuthenticatorSettingsStore> change)
	{
		using var registrationLock = Authenticator.RegistrationLock.Acquire();
		var store = Load();
		change(store);
		Save(store);
	}

	[UnconditionalSuppressMessage("Trimming", "IL2026", Justification = "TrimMode=partial keeps our types intact; IsTrimmable=false keeps Json.NET intact.")]
	public static AuthenticatorSettingsStore Load()
	{
		try
		{
			if (!File.Exists(FilePath))
				return new AuthenticatorSettingsStore();
			return JsonConvert.DeserializeObject<AuthenticatorSettingsStore>(File.ReadAllText(FilePath))
				   ?? new AuthenticatorSettingsStore();
		}
		catch
		{
			return new AuthenticatorSettingsStore();
		}
	}

	[UnconditionalSuppressMessage("Trimming", "IL2026", Justification = "TrimMode=partial keeps our types intact; IsTrimmable=false keeps Json.NET intact.")]
	public static void Save(AuthenticatorSettingsStore store)
	{
		try
		{
			Directory.CreateDirectory(AppPaths.SettingsDir);
			string tmp = FilePath + $".{Environment.ProcessId}.tmp";
			File.WriteAllText(tmp, JsonConvert.SerializeObject(store, Formatting.Indented));
			File.Move(tmp, FilePath, overwrite: true);
		}
		catch (Exception ex)
		{
			Log.Warn($"AuthenticatorSettingsStore.Save failed: {ex.Message}");
		}
	}
}
