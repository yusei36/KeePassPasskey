// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using KeePassLib.Security;
using KeePassLib.Utility;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;

namespace KeePassPasskey.Passkey;

// Private keys are always written as PKCS#8 ("BEGIN PRIVATE KEY"): KeePassXC/Botan accept nothing else.
internal static class PrivateKeyPem
{
	internal const string Pkcs8Label = "PRIVATE KEY";

	internal static ProtectedString Export(PrivateKeyInfo privateKeyInfo)
	{
		byte[] der = privateKeyInfo.GetEncoded();
		byte[] pem = null;
		try
		{
			pem = EncodePem(der, Pkcs8Label);
			return new ProtectedString(true, pem);
		}
		finally
		{
			MemUtil.ZeroByteArray(der);
			if (pem != null) MemUtil.ZeroByteArray(pem);
		}
	}

	// The plaintext key only ever lives in byte/char arrays that are zeroed after use, never in a string.
	internal static AsymmetricKeyParameter Load(ProtectedString privateKey)
	{
		if (privateKey == null || privateKey.IsEmpty)
			throw new CryptographicException("The entry holds no passkey private key");

		byte[] pem = privateKey.ReadUtf8();
		try
		{
			byte[] der = DecodePem(pem, Pkcs8Label);
			if (der == null)
				return LoadPrivateKeyFromOtherPem(pem);
			try { return PrivateKeyFactory.CreateKey(der); }
			finally { MemUtil.ZeroByteArray(der); }
		}
		finally { MemUtil.ZeroByteArray(pem); }
	}

	// Only for non-PKCS#8 PEM (e.g. SEC1, PKCS#1): PemReader needs the key as a string.
	private static AsymmetricKeyParameter LoadPrivateKeyFromOtherPem(byte[] pem)
	{
		using var sr = new StringReader(Encoding.UTF8.GetString(pem));
		var obj = new PemReader(sr).ReadObject();
		var key = obj is AsymmetricCipherKeyPair pair ? pair.Private : obj as AsymmetricKeyParameter;
		return key ?? throw new CryptographicException("The passkey private key is not a supported PEM key");
	}

	// Null when there is no such block or it carries headers (an encrypted key), so the caller falls back.
	internal static byte[] DecodePem(byte[] pem, string label)
	{
		byte[] begin = Encoding.ASCII.GetBytes("-----BEGIN " + label + "-----");
		byte[] end = Encoding.ASCII.GetBytes("-----END " + label + "-----");
		int bodyStart = IndexOf(pem, begin, 0);
		if (bodyStart < 0) return null;
		bodyStart += begin.Length;
		int bodyEnd = IndexOf(pem, end, bodyStart);
		if (bodyEnd < 0) return null;

		char[] base64 = new char[bodyEnd - bodyStart];
		int count = 0;
		try
		{
			for (int i = bodyStart; i < bodyEnd; i++)
			{
				char c = (char)pem[i];
				if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
				if (!IsBase64Char(c)) return null;
				base64[count++] = c;
			}
			return Convert.FromBase64CharArray(base64, 0, count);
		}
		catch (FormatException) { return null; }
		finally { MemUtil.ZeroArray(base64); }
	}

	private static bool IsBase64Char(char c)
		=> (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';

	private static int IndexOf(byte[] haystack, byte[] needle, int start)
	{
		for (int i = start; i <= haystack.Length - needle.Length; i++)
		{
			int j = 0;
			while (j < needle.Length && haystack[i + j] == needle[j]) j++;
			if (j == needle.Length) return i;
		}
		return -1;
	}

	// One exactly sized buffer, so a growing buffer leaves no partial copies of the key behind.
	internal static byte[] EncodePem(byte[] der, string label)
	{
		const string NewLine = "\r\n";
		string header = "-----BEGIN " + label + "-----" + NewLine;
		string footer = "-----END " + label + "-----" + NewLine;

		char[] base64 = new char[(der.Length + 2) / 3 * 4];
		try
		{
			Convert.ToBase64CharArray(der, 0, der.Length, base64, 0);
			int lineCount = (base64.Length + 63) / 64;
			var pem = new byte[header.Length + base64.Length + lineCount * NewLine.Length + footer.Length];

			int pos = Encoding.ASCII.GetBytes(header, 0, header.Length, pem, 0);
			for (int i = 0; i < base64.Length; i += 64)
			{
				int len = Math.Min(64, base64.Length - i);
				for (int j = 0; j < len; j++)
					pem[pos++] = (byte)base64[i + j];
				pem[pos++] = (byte)'\r';
				pem[pos++] = (byte)'\n';
			}
			Encoding.ASCII.GetBytes(footer, 0, footer.Length, pem, pos);
			return pem;
		}
		finally { MemUtil.ZeroArray(base64); }
	}
}
