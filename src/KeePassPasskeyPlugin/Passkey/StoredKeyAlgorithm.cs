// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using KeePassLib.Security;
using KeePassLib.Utility;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X9;

namespace KeePassPasskey.Passkey;

internal sealed class StoredKeyAlgorithm
{
	private StoredKeyAlgorithm(DerObjectIdentifier oid, DerObjectIdentifier curveOid, int rsaKeySizeBits)
	{
		Oid = oid;
		CurveOid = curveOid;
		RsaKeySizeBits = rsaKeySizeBits;
	}

	internal DerObjectIdentifier Oid { get; }
	internal DerObjectIdentifier CurveOid { get; }
	internal int RsaKeySizeBits { get; }

	internal static StoredKeyAlgorithm Read(ProtectedString privateKey)
	{
		if (privateKey == null || privateKey.IsEmpty) return null;

		byte[] pem = privateKey.ReadUtf8();
		try
		{
			return Read(pem, PrivateKeyPem.Pkcs8Label, ReadPkcs8)
				?? Read(pem, PrivateKeyPem.Sec1Label, ReadSec1)
				?? Read(pem, PrivateKeyPem.Pkcs1Label, ReadPkcs1);
		}
		finally { MemUtil.ZeroByteArray(pem); }
	}

	private static StoredKeyAlgorithm Read(byte[] pem, string label, Func<Base64DerReader, StoredKeyAlgorithm> read)
	{
		char[] base64 = PrivateKeyPem.ReadBase64Body(pem, label, out int count);
		if (base64 == null) return null;
		var reader = new Base64DerReader(base64, count);
		try { return read(reader); }
		catch (Exception) { return null; }
		finally
		{
			reader.Clear();
			MemUtil.ZeroArray(base64);
		}
	}

	private static StoredKeyAlgorithm ReadPkcs8(Base64DerReader der)
	{
		der.Enter(0x30);
		der.Skip(0x02);
		int algorithmEnd = der.Enter(0x30);
		var algorithm = der.ReadOid();
		if (X9ObjectIdentifiers.IdECPublicKey.Equals(algorithm))
			return new StoredKeyAlgorithm(algorithm, der.ReadOid(), 0);
		if (!PkcsObjectIdentifiers.RsaEncryption.Equals(algorithm))
			return new StoredKeyAlgorithm(algorithm, null, 0);

		der.Position = algorithmEnd;
		der.Enter(0x04);
		return ReadPkcs1(der);
	}

	private static StoredKeyAlgorithm ReadSec1(Base64DerReader der)
	{
		der.Enter(0x30);
		der.Skip(0x02);
		der.Skip(0x04);
		der.Enter(0xA0);
		return new StoredKeyAlgorithm(X9ObjectIdentifiers.IdECPublicKey, der.ReadOid(), 0);
	}

	private static StoredKeyAlgorithm ReadPkcs1(Base64DerReader der)
	{
		der.Enter(0x30);
		der.Skip(0x02);
		return new StoredKeyAlgorithm(PkcsObjectIdentifiers.RsaEncryption, null, der.ReadIntegerBitLength());
	}

	private sealed class Base64DerReader
	{
		private readonly char[] _base64;
		private readonly int _count;
		private readonly byte[] _group = new byte[3];
		private int _groupLength;
		private int _groupIndex = -1;

		internal Base64DerReader(char[] base64, int count)
		{
			_base64 = base64;
			_count = count;
		}

		internal int Position { get; set; }

		internal void Clear()
		{
			MemUtil.ZeroByteArray(_group);
			_groupIndex = -1;
		}

		internal int Enter(byte tag)
		{
			if (ReadByte() != tag) throw new FormatException("Unexpected DER tag");
			int length = ReadByte();
			if (length > 0x80 && length <= 0x84)
			{
				int lengthBytes = length & 0x7F;
				length = 0;
				for (int i = 0; i < lengthBytes; i++)
					length = checked((length << 8) | ReadByte());
			}
			else if (length >= 0x80)
				throw new FormatException("Unsupported DER length");
			return checked(Position + length);
		}

		internal void Skip(byte tag) => Position = Enter(tag);

		internal DerObjectIdentifier ReadOid()
		{
			int end = Enter(0x06);
			int length = end - Position;
			if (length <= 0 || length > 64) throw new FormatException("Unsupported OID length");
			var encoding = new byte[length + 2];
			encoding[0] = 0x06;
			encoding[1] = (byte)length;
			for (int i = 0; i < length; i++)
				encoding[i + 2] = ReadByte();
			return DerObjectIdentifier.GetInstance(Asn1Object.FromByteArray(encoding));
		}

		internal int ReadIntegerBitLength()
		{
			int end = Enter(0x02);
			while (Position < end)
			{
				int remaining = end - Position;
				byte b = ReadByte();
				if (b == 0) continue;
				int bits = (remaining - 1) * 8;
				for (; b != 0; b >>= 1) bits++;
				return bits;
			}
			throw new FormatException("Empty DER integer");
		}

		private byte ReadByte()
		{
			int groupIndex = Position / 3;
			if (groupIndex != _groupIndex)
			{
				if ((groupIndex + 1) * 4 > _count) throw new FormatException("Truncated DER");
				byte[] decoded = Convert.FromBase64CharArray(_base64, groupIndex * 4, 4);
				try
				{
					Array.Copy(decoded, _group, decoded.Length);
					_groupLength = decoded.Length;
					_groupIndex = groupIndex;
				}
				finally { MemUtil.ZeroByteArray(decoded); }
			}
			int offset = Position % 3;
			if (offset >= _groupLength) throw new FormatException("Truncated DER");
			Position++;
			return _group[offset];
		}
	}
}
