// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Security.Cryptography;
using KeePassLib.Security;
using KeePassLib.Utility;
using KeePassPasskeyShared.Passkey;

namespace KeePassPasskey.Passkey.Prf;

// The per-passkey PRF secret (KPEX_PASSKEY_PRF): 32 random bytes, base64url without padding.
// The plaintext only lives in arrays that are zeroed after use.
internal static class PrfSecret
{
	internal const int SecretLength = 32;

	internal static ProtectedString Generate()
	{
		var secret = new byte[SecretLength];
		byte[] encoded = null;
		try
		{
			using (var rng = new RNGCryptoServiceProvider())
				rng.GetBytes(secret);
			encoded = EncodeBase64Url(secret);
			return new ProtectedString(true, encoded);
		}
		finally
		{
			MemUtil.ZeroByteArray(secret);
			if (encoded != null) MemUtil.ZeroByteArray(encoded);
		}
	}

	// False when the secret does not decode to exactly 32 bytes or a salt is missing: no PRF result
	// is better than one from a wrong key.
	internal static bool TryEvaluate(ProtectedString secret, byte[] salt1, byte[] salt2, out byte[] output1, out byte[] output2, out string error)
	{
		output1 = null;
		output2 = null;
		error = null;
		if (secret == null || secret.IsEmpty)
		{
			error = "no secret";
			return false;
		}
		if (salt1 == null)
		{
			error = "no salt";
			return false;
		}

		byte[] key = DecodeBase64Url(secret.ReadUtf8());
		if (key == null)
		{
			error = "not base64";
			return false;
		}
		try
		{
			if (key.Length != SecretLength)
			{
				error = $"{key.Length} bytes instead of {SecretLength}";
				return false;
			}
			using (var hmac = new HMACSHA256(key))
			{
				output1 = hmac.ComputeHash(salt1);
				if (salt2 != null) output2 = hmac.ComputeHash(salt2);
			}
			return true;
		}
		finally
		{
			MemUtil.ZeroByteArray(key);
		}
	}

	internal static bool TryEvaluate(ProtectedString secret, PrfSalts salts, out byte[] output1, out byte[] output2, out string error)
	{
		if (salts == null || !salts.IsValid)
		{
			output1 = null;
			output2 = null;
			error = "invalid salts";
			return false;
		}
		return TryEvaluate(secret, salts.First, salts.Second, out output1, out output2, out error);
	}

	private static byte[] EncodeBase64Url(byte[] data)
	{
		char[] chars = new char[(data.Length + 2) / 3 * 4];
		try
		{
			int length = Convert.ToBase64CharArray(data, 0, data.Length, chars, 0);
			while (length > 0 && chars[length - 1] == '=') length--;
			var result = new byte[length];
			for (int i = 0; i < length; i++)
			{
				char c = chars[i];
				result[i] = (byte)(c == '+' ? '-' : c == '/' ? '_' : c);
			}
			return result;
		}
		finally
		{
			MemUtil.ZeroArray(chars);
		}
	}

	// Accepts base64url and standard base64, padded or not. Zeroes the input.
	private static byte[] DecodeBase64Url(byte[] text)
	{
		char[] chars = new char[text.Length + 3];
		try
		{
			int count = 0;
			foreach (byte b in text)
			{
				char c = (char)b;
				if (c == '=' || c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
				if (c == '-') c = '+';
				else if (c == '_') c = '/';
				else if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'))
					return null;
				chars[count++] = c;
			}
			if (count % 4 == 1) return null;
			while (count % 4 != 0) chars[count++] = '=';
			return Convert.FromBase64CharArray(chars, 0, count);
		}
		catch (FormatException)
		{
			return null;
		}
		finally
		{
			MemUtil.ZeroArray(chars);
			MemUtil.ZeroByteArray(text);
		}
	}
}
