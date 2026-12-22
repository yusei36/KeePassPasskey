// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using KeePassPasskeyShared;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class AuthenticatorDataTests
{
	private const string RpId = "example.com";

	private static byte[] RpIdHash()
	{
		using var sha = SHA256.Create();
		return sha.ComputeHash(Encoding.UTF8.GetBytes(RpId));
	}

	[Fact]
	public void Authentication_IsRpIdHashFlagsAndBigEndianSignCount()
	{
		byte[] data = AuthenticatorData.BuildForAuthentication(RpId, 0x01020304, true, true);

		Assert.Equal(RpIdHash().Concat(new byte[] { 0x1D, 1, 2, 3, 4 }), data);
	}

	[Fact]
	public void Registration_AppendsTheAttestedCredentialData()
	{
		byte[] aaguid = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
		byte[] credentialId = Enumerable.Repeat((byte)0xAB, 300).ToArray();
		byte[] coseKey = { 0xA1, 0x01, 0x02 };

		byte[] data = AuthenticatorData.BuildForRegistration(RpId, aaguid, credentialId, coseKey, true, true);

		var expected = RpIdHash()
			.Concat(new byte[] { 0x5D, 0, 0, 0, 0 })
			.Concat(aaguid)
			.Concat(new byte[] { 0x01, 0x2C })
			.Concat(credentialId)
			.Concat(coseKey);
		Assert.Equal(expected, data);
	}

	[Theory]
	[InlineData(false, false, 0x05)]
	[InlineData(true, false, 0x0D)]
	[InlineData(true, true, 0x1D)]
	[InlineData(false, true, 0x05)] // a synced passkey must be sync-eligible, so BS alone is dropped
	public void BackupFlags_NeverSetStateWithoutEligibility(bool eligible, bool state, byte expected)
	{
		Assert.Equal(expected, AuthenticatorData.BuildForAuthentication(RpId, 0, eligible, state)[32]);
		Assert.Equal(expected | 0x40, AuthenticatorData.BuildForRegistration(RpId, new byte[16], new byte[32], new byte[1], eligible, state)[32]);
	}
}
