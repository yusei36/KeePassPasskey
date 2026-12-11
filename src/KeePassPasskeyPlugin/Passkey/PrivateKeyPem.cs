// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using KeePassLib.Security;
using KeePassLib.Utility;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;

namespace KeePassPasskey.Passkey;

// Private keys are always written as PKCS#8 ("BEGIN PRIVATE KEY"): KeePassXC/Botan accept nothing else.
internal static class PrivateKeyPem
{
	internal const string Pkcs8Label = "PRIVATE KEY";
	internal const string Sec1Label = "EC PRIVATE KEY";
	internal const string Pkcs1Label = "RSA PRIVATE KEY";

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
		try { return PrivateKeyFactory.CreateKey(ReadPrivateKeyInfo(pem)); }
		catch (Exception ex) when (ex is IOException || ex is ArgumentException || ex is InvalidCastException)
		{
			throw new CryptographicException("The passkey private key is malformed", ex);
		}
		finally { MemUtil.ZeroByteArray(pem); }
	}

	// PKCS#8, or the SEC1 / PKCS#1 forms other tools write, wrapped into PKCS#8.
	private static PrivateKeyInfo ReadPrivateKeyInfo(byte[] pem)
	{
		byte[] der;
		if ((der = DecodePem(pem, Pkcs8Label)) != null)
			return ParseDer(der, PrivateKeyInfo.GetInstance);
		if ((der = DecodePem(pem, Sec1Label)) != null)
			return ParseDer(der, asn1 =>
			{
				var ecKey = ECPrivateKeyStructure.GetInstance(asn1);
				if (ecKey.Parameters == null)
					throw new CryptographicException("The passkey EC private key names no curve");
				return new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey, ecKey.Parameters), ecKey);
			});
		if ((der = DecodePem(pem, Pkcs1Label)) != null)
			return ParseDer(der, asn1 => new PrivateKeyInfo(
				new AlgorithmIdentifier(PkcsObjectIdentifiers.RsaEncryption, DerNull.Instance), RsaPrivateKeyStructure.GetInstance(asn1)));
		throw new CryptographicException("The passkey private key is not a supported PEM key");
	}

	private static PrivateKeyInfo ParseDer(byte[] der, Func<Asn1Object, PrivateKeyInfo> parse)
	{
		try { return parse(Asn1Object.FromByteArray(der)); }
		finally { MemUtil.ZeroByteArray(der); }
	}

	// Null when there is no such block or it carries headers (an encrypted key), so the caller tries the next form.
	internal static byte[] DecodePem(byte[] pem, string label)
	{
		char[] base64 = ReadBase64Body(pem, label, out int count);
		if (base64 == null) return null;
		try { return Convert.FromBase64CharArray(base64, 0, count); }
		catch (FormatException) { return null; }
		finally { MemUtil.ZeroArray(base64); }
	}

	internal static char[] ReadBase64Body(byte[] pem, string label, out int count)
	{
		count = 0;
		byte[] begin = Encoding.ASCII.GetBytes("-----BEGIN " + label + "-----");
		byte[] end = Encoding.ASCII.GetBytes("-----END " + label + "-----");
		int bodyStart = IndexOf(pem, begin, 0);
		if (bodyStart < 0) return null;
		bodyStart += begin.Length;
		int bodyEnd = IndexOf(pem, end, bodyStart);
		if (bodyEnd < 0) return null;

		char[] base64 = new char[bodyEnd - bodyStart];
		for (int i = bodyStart; i < bodyEnd; i++)
		{
			char c = (char)pem[i];
			if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
			if (!IsBase64Char(c))
			{
				MemUtil.ZeroArray(base64);
				count = 0;
				return null;
			}
			base64[count++] = c;
		}
		return base64;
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
