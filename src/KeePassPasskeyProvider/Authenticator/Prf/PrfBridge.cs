// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Passkey;
using KeePassPasskeyProvider.Util;

namespace KeePassPasskeyProvider.Authenticator.Prf;

// The provider half of PRF: between Windows' CTAP messages and the pipe. Every malformed input
// yields no PRF result rather than a possibly wrong one.
internal static class PrfBridge
{
	internal static PrfEvalRequest? ReadEval(byte[] extensionsMap, string rpId, [CallerMemberName] string member = "")
	{
		var eval = PrfExtension.ReadEval(extensionsMap, out string? error);
		if (error != null)
			Log.Warn($"PRF eval from {rpId} is malformed ({error}), no PRF result", member);
		return eval;
	}

	internal static void ApplyTo(GetAssertionRequest request, PrfEvalRequest? eval)
	{
		request.PrfEval = PrfSaltsDto.From(eval?.Default);
		request.PrfEvalByCredential = eval?.ByCredential?.ToDictionary(e => e.Key, e => PrfSaltsDto.From(e.Value));
	}

	internal static unsafe void AppendEnabledSignal(MakeCredentialResponse response, ref uint cbEncoded, ref byte* pbEncoded, [CallerMemberName] string member = "")
	{
		if (response.PrfEnabled != true) return;
		if (PrfSupport.IsPlatformReady)
			AppendPrfEnabled(ref cbEncoded, ref pbEncoded);
		else
			Log.Info($"PRF enabled signal not sent, platform not ready, webauthn.dll {PrfSupport.WebAuthnVersion}", member);
	}

	/// <summary>
	/// Adds {"prf": {"enabled": true}} as key 6 of the encoded attestation, which the encoder cannot
	/// produce. Windows passes it on only when the website asked for PRF. On any surprise the
	/// response stays as encoded, so the create still succeeds, without PRF.
	/// </summary>
	private static unsafe void AppendPrfEnabled(ref uint cbEncoded, ref byte* pbEncoded)
	{
		var patched = PrfExtension.AppendUnsignedExtensionOutputs(PluginAuthenticator.CopyBytes(cbEncoded, pbEncoded), PrfExtension.BuildRegistrationOutput());
		if (patched == null)
		{
			Log.Warn("PRF enabled signal not sent, unexpected attestation encoding");
			return;
		}

		// The platform frees the response with CoTaskMemFree, so the replacement must come from the same allocator.
		var buffer = (byte*)Marshal.AllocCoTaskMem(patched.Length);
		Marshal.Copy(patched, 0, (nint)buffer, patched.Length);
		Marshal.FreeCoTaskMem((nint)pbEncoded);
		pbEncoded = buffer;
		cbEncoded = (uint)patched.Length;
		Log.Info("PRF enabled signal sent");
	}

	internal static byte[]? BuildAssertionOutput(GetAssertionResponse response, PrfEvalRequest? eval, [CallerMemberName] string member = "")
	{
		byte[]? output = BuildPrfOutput(response);
		if (eval != null)
			Log.Info($"PRF eval={eval.Default != null} byCredential={eval.ByCredential?.Count ?? 0} results={output != null}", member);
		return output;
	}

	private static byte[]? BuildPrfOutput(GetAssertionResponse response)
	{
		if (string.IsNullOrEmpty(response.PrfOutput1)) return null;
		try
		{
			var first = Base64Url.Decode(response.PrfOutput1);
			var second = string.IsNullOrEmpty(response.PrfOutput2) ? null : Base64Url.Decode(response.PrfOutput2);
			if (first.Length != PrfSalts.SaltLength || (second != null && second.Length != PrfSalts.SaltLength))
			{
				Log.Warn("PRF output from KeePass has the wrong length, no PRF result");
				return null;
			}
			return PrfExtension.BuildAssertionOutput(first, second);
		}
		catch (FormatException)
		{
			Log.Warn("PRF output from KeePass is not base64url, no PRF result");
			return null;
		}
	}

	internal static void NotifyIfPlatformNotReady(PrfEvalRequest? eval, string rpId, [CallerMemberName] string member = "")
	{
		if (eval == null || PrfSupport.IsPlatformReady) return;
		Log.Warn($"PRF requested by {rpId}, platform not ready, webauthn.dll {PrfSupport.WebAuthnVersion}", member);
		Notifier.ShowPrfNeedsWindowsUpdate(rpId);
	}
}
