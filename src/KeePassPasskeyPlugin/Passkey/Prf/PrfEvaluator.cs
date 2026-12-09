// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassLib.Security;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Settings;

namespace KeePassPasskey.Passkey.Prf;

// The plugin half of PRF: the secret a new passkey gets, and the outputs a sign-in returns.
internal static class PrfEvaluator
{
	// Windows asks for PRF on every create, so the setting alone decides whether a passkey gets a secret.
	internal static ProtectedString NewSecret(KeePassPasskeySettings settings)
		=> settings.CreatePrfSecret ? PrfSecret.Generate() : null;

	// An evalByCredential entry for this passkey wins over eval, and an invalid one never falls back to it.
	internal static void AddPrfOutputs(GetAssertionRequest req, PasskeyCredential credential, GetAssertionResponse response)
	{
		PrfSaltsDto chosen = null;
		if (req.PrfEvalByCredential != null && credential.CredentialId != null)
			req.PrfEvalByCredential.TryGetValue(credential.CredentialId, out chosen);
		chosen ??= req.PrfEval;
		if (chosen == null) return;

		var salts = chosen.ToSalts();
		if (!salts.IsValid)
		{
			Log.Warn($"PRF eval for {req.RpId} is malformed, no PRF result");
			return;
		}
		if (credential.PrfSecret == null || credential.PrfSecret.IsEmpty)
		{
			Log.Info($"PRF requested for {req.RpId}, passkey has no PRF secret");
			return;
		}
		if (!PrfSecret.TryEvaluate(credential.PrfSecret, salts, out var output1, out var output2, out string error))
		{
			Log.Warn($"PRF secret of the passkey for {req.RpId} is invalid ({error}), no PRF result");
			return;
		}
		response.PrfOutput1 = Base64Url.Encode(output1);
		response.PrfOutput2 = output2 != null ? Base64Url.Encode(output2) : null;
	}
}
