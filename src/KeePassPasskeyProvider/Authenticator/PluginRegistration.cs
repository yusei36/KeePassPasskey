// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassPasskeyProvider.Authenticator.Native;
using KeePassPasskeyProvider.Util;
using KeePassPasskeyShared;
using PeterO.Cbor;

namespace KeePassPasskeyProvider.Authenticator;

/// <summary>
/// Manages registration/unregistration of the plugin with the Windows passkey platform.
/// </summary>
internal static unsafe class PluginRegistration
{
	/// <summary>
	/// Ensures the plugin is registered with the Windows passkey platform.
	/// Returns false if registration failed.
	/// </summary>
	public static bool EnsureRegistered()
	{
		int stateHr = GetState(out _);
		if (stateHr >= HResults.S_OK) return true;

		int hr = Register();
		if (hr < HResults.S_OK) Log.Error($"Auto-registration failed hr=0x{hr:X8}");
		return hr >= HResults.S_OK;
	}

	/// <summary>
	/// Like <see cref="EnsureRegistered"/>, and also pushes the details again when they differ from
	/// what was last pushed. Windows keeps a registration across app updates, so without this a
	/// version that adds algorithms would stay registered with the old list, and Windows would not
	/// offer it to a website that asks only for the new ones. Runs once per change.
	/// </summary>
	public static bool EnsureRegisteredAndCurrent()
	{
		if (!EnsureRegistered()) return false;

		Guid aaguid = AuthenticatorIdentity.EffectiveAaguid;
		string current = DetailsFingerprint(BuildAuthenticatorInfoCbor(PluginConstants.AaguidToRfc4122Bytes(aaguid)));
		if (current == AuthenticatorSettingsStore.Load().RegisteredDetailsFingerprint) return true;

		Log.Info("Registered details are outdated or unknown; pushing them again");
		int hr = UpdateDetails(aaguid);
		if (hr < HResults.S_OK) Log.Warn($"Pushing the current details failed hr=0x{hr:X8}");
		return true;
	}

	/// <summary>Registers the plugin with the Windows passkey platform.</summary>
	public static int Register()
	{
		byte[] authenticatorInfo = BuildAuthenticatorInfoCbor();
		LogAuthenticatorDetails("Register", AuthenticatorIdentity.EffectiveAaguid);

		Guid clsid = PluginConstants.KeePassPasskeyProviderClsid;

#if DEBUG
		string lightSvg = LogoResources.DarkThemeSvg;
		string darkSvg = LogoResources.LightThemeSvg;
#else
		string lightSvg = LogoResources.LightThemeSvg;
		string darkSvg = LogoResources.DarkThemeSvg;
#endif
		fixed (char* namePtr = PluginConstants.PluginName)
		fixed (char* rpIdPtr = PluginConstants.PluginRpId)
		fixed (byte* infoPtr = authenticatorInfo)
		fixed (char* lightSvgPtr = lightSvg)
		fixed (char* darkSvgPtr = darkSvg)
		{
			var options = new WebAuthnPluginAddAuthenticatorOptions
			{
				pwszAuthenticatorName = namePtr,
				rclsid = &clsid,
				pwszPluginRpId = rpIdPtr,
				pwszLightThemeLogoSvg = lightSvgPtr,
				pwszDarkThemeLogoSvg = darkSvgPtr,
				cbAuthenticatorInfo = (uint)authenticatorInfo.Length,
				pbAuthenticatorInfo = infoPtr,
				cSupportedRpIds = 0,
				ppwszSupportedRpIds = null,
			};

			WebAuthnPluginAddAuthenticatorResponse* pResponse = null;
			int hr = WebAuthnPluginApi.WebAuthNPluginAddAuthenticator(&options, &pResponse);
			if (hr < HResults.S_OK)
			{
				Log.Error($"WebAuthNPluginAddAuthenticator failed hr=0x{hr:X8}");
				return hr;
			}

			// The signing public key is fetched live per operation from the platform
			// (see SignatureVerifier.GetOperationSigningPublicKey), so the response is
			// only freed here.
			WebAuthnPluginApi.WebAuthNPluginFreeAddAuthenticatorResponse(pResponse);
		}

		RecordPushedDetails(authenticatorInfo);
		Log.Info("Succeeded");
		return HResults.S_OK;
	}

	/// <summary>
	/// Updates the already-registered authenticator's details in place (currently the AAGUID
	/// carried in the CTAP authenticatorGetInfo blob) via WebAuthNPluginUpdateAuthenticatorDetails.
	/// Unlike unregister+register this keeps the platform op-signing key, so no key rotation occurs.
	/// The authenticator must already be registered; this ensures that first.
	/// </summary>
	public static int UpdateDetails(Guid aaguid)
	{
		if (!EnsureRegistered())
		{
			Log.Error("Can't update details, the authenticator isn't registered");
			return HResults.E_FAIL;
		}

		byte[] authenticatorInfo = BuildAuthenticatorInfoCbor(PluginConstants.AaguidToRfc4122Bytes(aaguid));
		LogAuthenticatorDetails("UpdateDetails", aaguid);

		Guid clsid = PluginConstants.KeePassPasskeyProviderClsid;

#if DEBUG
		string lightSvg = LogoResources.DarkThemeSvg;
		string darkSvg = LogoResources.LightThemeSvg;
#else
		string lightSvg = LogoResources.LightThemeSvg;
		string darkSvg = LogoResources.DarkThemeSvg;
#endif
		fixed (char* namePtr = PluginConstants.PluginName)
		fixed (byte* infoPtr = authenticatorInfo)
		fixed (char* lightSvgPtr = lightSvg)
		fixed (char* darkSvgPtr = darkSvg)
		{
			var details = new WebAuthnPluginUpdateAuthenticatorDetails
			{
				pwszAuthenticatorName = namePtr,
				rclsid = &clsid,
				rclsidNew = &clsid, // CLSID is unchanged; only the details are updated
				pwszLightThemeLogoSvg = lightSvgPtr,
				pwszDarkThemeLogoSvg = darkSvgPtr,
				cbAuthenticatorInfo = (uint)authenticatorInfo.Length,
				pbAuthenticatorInfo = infoPtr,
				cSupportedRpIds = 0,
				ppwszSupportedRpIds = null,
			};

			int hr = WebAuthnPluginApi.WebAuthNPluginUpdateAuthenticatorDetails(&details);
			if (hr < HResults.S_OK)
			{
				Log.Error($"WebAuthNPluginUpdateAuthenticatorDetails failed hr=0x{hr:X8}");
				return hr;
			}
		}

		RecordPushedDetails(authenticatorInfo);
		Log.Info("Succeeded");
		return HResults.S_OK;
	}

	private static void RecordPushedDetails(byte[] authenticatorInfo)
	{
		string fingerprint = DetailsFingerprint(authenticatorInfo);
		AuthenticatorSettingsStore.Update(s => s.RegisteredDetailsFingerprint = fingerprint);
	}

	// Covers everything Register/UpdateDetails send that can change between versions.
	private static string DetailsFingerprint(byte[] authenticatorInfo)
	{
		using var sha = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
		foreach (string s in new[] { PluginConstants.PluginName, LogoResources.LightThemeSvg, LogoResources.DarkThemeSvg })
		{
			sha.AppendData(System.Text.Encoding.UTF8.GetBytes(s));
			sha.AppendData(new byte[] { 0 });
		}
		sha.AppendData(authenticatorInfo);
		return Convert.ToHexString(sha.GetHashAndReset());
	}

	/// <summary>Unregisters the plugin from the Windows passkey platform.</summary>
	public static int Unregister()
	{
		int hr = WebAuthnPluginApi.WebAuthNPluginRemoveAuthenticator(PluginConstants.KeePassPasskeyProviderClsid);
		if (hr < HResults.S_OK)
		{
			Log.Error($"WebAuthNPluginRemoveAuthenticator failed hr=0x{hr:X8}");
			return hr;
		}
		Log.Info("Succeeded");
		return hr;
	}

	/// <summary>Queries whether the plugin is enabled in Windows Settings.</summary>
	public static int GetState(out AuthenticatorState state)
	{
		state = AuthenticatorState.AuthenticatorState_Disabled;
		int hr = WebAuthnPluginApi.WebAuthNPluginGetAuthenticatorState(
			PluginConstants.KeePassPasskeyProviderClsid, (AuthenticatorState*)System.Runtime.CompilerServices.Unsafe.AsPointer(ref state));
		Log.Info($"hr=0x{hr:X8} state={state}");
		return hr;
	}

	/// <summary>
	/// Builds the CTAP2 authenticatorGetInfo CBOR blob.
	/// Format: {1: ["FIDO_2_0", "FIDO_2_1"], 2: ["prf", "hmac-secret"],
	///          3: h'AAGUID', 4: {rk:true,up:true,uv:true},
	///          9: ["internal"], 10: [{alg:-7,type:"public-key"},{alg:-8,...},{alg:-257,...},
	///          {alg:-48,...},{alg:-49,...},{alg:-50,...}]}
	/// Keys sorted per CTAP2 canonical ordering.
	/// </summary>
	private static byte[] BuildAuthenticatorInfoCbor(byte[]? aaguidBytes = null)
	{
		var encodeOptions = new CBOREncodeOptions("ctap2canonical=true");
		var info = CBORObject.NewMap();

		// 1: versions
		info.Add(1, CBORObject.NewArray().Add("FIDO_2_0").Add("FIDO_2_1"));

		// 2: extensions
		info.Add(2, CBORObject.NewArray().Add("prf").Add("hmac-secret"));

		// 3: aaguid (16-byte bstr) - the passed value, or the stored/default one via AuthenticatorIdentity
		info.Add(3, aaguidBytes ?? AuthenticatorIdentity.EffectiveAaguidBytes);

		// 4: options {rk:true, up:true, uv:true}
		info.Add(4, CBORObject.NewMap().Add("rk", true).Add("up", true).Add("uv", true));

		// 9: transports
		info.Add(9, CBORObject.NewArray().Add("internal"));

		// 10: algorithms - ES256, EdDSA, RS256, ML-DSA-44, ML-DSA-65, ML-DSA-87; all supported ones,
		// whatever the on/off switches say (those change without a re-registration)
		var algorithms = CBORObject.NewArray();
		algorithms.Add(CBORObject.NewMap().Add("alg", -7).Add("type", "public-key"));
		algorithms.Add(CBORObject.NewMap().Add("alg", -8).Add("type", "public-key"));
		algorithms.Add(CBORObject.NewMap().Add("alg", -257).Add("type", "public-key"));
		algorithms.Add(CBORObject.NewMap().Add("alg", -48).Add("type", "public-key"));
		algorithms.Add(CBORObject.NewMap().Add("alg", -49).Add("type", "public-key"));
		algorithms.Add(CBORObject.NewMap().Add("alg", -50).Add("type", "public-key"));
		info.Add(10, algorithms);

		return info.EncodeToBytes(encodeOptions);
	}

	/// <summary>
	/// Logs the full authenticator descriptor being sent to Windows. Because this feature lets the
	/// AAGUID be spoofed, register/update issues are much easier to diagnose with the exact values
	/// (none of which are secret) recorded at the moment they are pushed to the platform.
	/// </summary>
	private static void LogAuthenticatorDetails(string op, Guid aaguid)
	{
		Log.Info(
			$"{op} details: name='{PluginConstants.PluginName}' " +
			$"clsid={PluginConstants.KeePassPasskeyProviderClsid} " +
			$"pluginRpId={PluginConstants.PluginRpId} " +
			$"aaguid={aaguid}{(aaguid != AuthenticatorIdentity.DefaultAaguid ? $" (spoofed, default={AuthenticatorIdentity.DefaultAaguid})" : " (default)")} " +
			$"versions=[FIDO_2_0,FIDO_2_1] extensions=[prf,hmac-secret] transports=[internal] " +
			$"algorithms=[ES256(-7),EdDSA(-8),RS256(-257),ML-DSA-44(-48),ML-DSA-65(-49),ML-DSA-87(-50)] options={{rk,up,uv}} " +
			$"lightLogo={LogoResources.LightThemeSvg.Length}chars darkLogo={LogoResources.DarkThemeSvg.Length}chars");
	}
}
