// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using PeterO.Cbor;

namespace KeePassPasskeyShared.Passkey;

// One PRF evaluation input: the already hashed salts. Invalid is kept distinct from absent, so a
// malformed request yields no PRF result instead of falling back to another input.
public sealed class PrfSalts
{
	public const int SaltLength = 32;

	public static readonly PrfSalts Invalid = new PrfSalts(null, null, false);

	private PrfSalts(byte[] first, byte[] second, bool isValid)
	{
		First = first;
		Second = second;
		IsValid = isValid;
	}

	public byte[] First { get; }
	public byte[] Second { get; }
	public bool IsValid { get; }

	public static PrfSalts Create(byte[] first, byte[] second)
	{
		if (first == null || first.Length != SaltLength) return Invalid;
		if (second != null && second.Length != SaltLength) return Invalid;
		return new PrfSalts(first, second, true);
	}
}

public sealed class PrfEvalRequest
{
	public PrfEvalRequest(PrfSalts @default, IDictionary<string, PrfSalts> byCredential)
	{
		Default = @default;
		ByCredential = byCredential;
	}

	public PrfSalts Default { get; }

	public IDictionary<string, PrfSalts> ByCredential { get; }
}

public static class PrfExtension
{
	private const string Prf = "prf";
	private const string Eval = "eval";
	private const string EvalByCredential = "evalByCredential";
	private const string First = "first";
	private const string Second = "second";

	private const int KeyUnsignedExtensionOutputs = 6;

	// Reads prf.eval and prf.evalByCredential from a CTAP extensions map. Null when neither is present,
	// which is the normal no-PRF case (error null). Malformed input never throws.
	public static PrfEvalRequest ReadEval(byte[] extensionsMap, out string error)
	{
		error = null;
		if (extensionsMap == null || extensionsMap.Length == 0) return null;

		CBORObject map;
		try { map = CBORObject.DecodeFromBytes(extensionsMap); }
		catch (CBORException) { return null; }
		if (map.Type != CBORType.Map) return null;

		var prf = map[Prf];
		if (prf == null) return null;
		if (prf.Type != CBORType.Map)
		{
			error = "prf is not a map";
			return new PrfEvalRequest(PrfSalts.Invalid, null);
		}

		var eval = prf[Eval];
		var byCredential = prf[EvalByCredential];
		if (eval == null && byCredential == null) return null;

		PrfSalts defaultSalts = null;
		if (eval != null)
			defaultSalts = ReadSalts(eval, "eval", ref error);

		Dictionary<string, PrfSalts> entries = null;
		if (byCredential != null)
		{
			if (byCredential.Type != CBORType.Map)
			{
				error ??= "evalByCredential is not a map";
				return new PrfEvalRequest(PrfSalts.Invalid, null);
			}
			entries = new Dictionary<string, PrfSalts>(StringComparer.Ordinal);
			foreach (var key in byCredential.Keys)
			{
				if (key.Type != CBORType.ByteString)
				{
					error ??= "evalByCredential has a key that is not a byte string";
					return new PrfEvalRequest(PrfSalts.Invalid, null);
				}
				entries[Base64Url.Encode(key.GetByteString())] = ReadSalts(byCredential[key], "evalByCredential entry", ref error);
			}
		}

		return new PrfEvalRequest(defaultSalts, entries);
	}

	private static PrfSalts ReadSalts(CBORObject value, string name, ref string error)
	{
		if (value.Type != CBORType.Map)
		{
			error ??= $"{name} is not a map";
			return PrfSalts.Invalid;
		}
		var first = ReadSalt(value[First], $"{name} first", required: true, ref error, out bool firstOk);
		var second = ReadSalt(value[Second], $"{name} second", required: false, ref error, out bool secondOk);
		return firstOk && secondOk ? PrfSalts.Create(first, second) : PrfSalts.Invalid;
	}

	private static byte[] ReadSalt(CBORObject value, string name, bool required, ref string error, out bool ok)
	{
		ok = false;
		if (value == null)
		{
			if (required) error ??= $"{name} missing";
			else ok = true;
			return null;
		}
		if (value.Type != CBORType.ByteString)
		{
			error ??= $"{name} is not a byte string";
			return null;
		}
		var bytes = value.GetByteString();
		if (bytes.Length != PrfSalts.SaltLength)
		{
			error ??= $"{name} is {bytes.Length} bytes";
			return null;
		}
		ok = true;
		return bytes;
	}

	// CTAP get-assertion unsignedExtensionOutputs (key 8).
	public static byte[] BuildAssertionOutput(byte[] first, byte[] second)
	{
		var results = CBORObject.NewOrderedMap().Add(First, first);
		if (second != null) results.Add(Second, second);
		return CBORObject.NewOrderedMap()
			.Add(Prf, CBORObject.NewOrderedMap().Add("results", results))
			.EncodeToBytes();
	}

	// CTAP make-credential unsignedExtensionOutputs (key 6).
	public static byte[] BuildRegistrationOutput()
	{
		return CBORObject.NewOrderedMap()
			.Add(Prf, CBORObject.NewOrderedMap().Add("enabled", true))
			.EncodeToBytes();
	}

	// Adds key 6 to an encoded make-credential response, leaving the existing entries byte for byte.
	// Null when the response is not the shape the platform encoder produces.
	public static byte[] AppendUnsignedExtensionOutputs(byte[] encodedResponse, byte[] outputs)
	{
		if (encodedResponse == null || encodedResponse.Length == 0 || outputs == null || outputs.Length == 0) return null;
		try
		{
			var response = CBORObject.DecodeFromBytes(encodedResponse);
			if (response.Type != CBORType.Map) return null;
			var keys = new HashSet<int>();
			foreach (var key in response.Keys)
			{
				if (!key.IsNumber || !key.AsNumber().CanFitInInt32()) return null;
				int k = key.AsInt32Value();
				if (k < 1 || k >= KeyUnsignedExtensionOutputs) return null;
				keys.Add(k);
			}
			if (!keys.Contains(1) || !keys.Contains(2) || !keys.Contains(3)) return null;

			if (CBORObject.DecodeFromBytes(outputs).Type != CBORType.Map) return null;

			// A definite-length map of fewer than 23 entries has its count in the first byte.
			byte header = encodedResponse[0];
			if (header < 0xA0 || header >= 0xB7 || header - 0xA0 != keys.Count) return null;

			var result = new byte[encodedResponse.Length + 1 + outputs.Length];
			Buffer.BlockCopy(encodedResponse, 0, result, 0, encodedResponse.Length);
			result[0] = (byte)(header + 1);
			result[encodedResponse.Length] = KeyUnsignedExtensionOutputs;
			Buffer.BlockCopy(outputs, 0, result, encodedResponse.Length + 1, outputs.Length);
			return result;
		}
		catch (CBORException)
		{
			return null;
		}
	}
}
