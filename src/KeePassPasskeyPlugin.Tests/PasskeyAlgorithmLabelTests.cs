// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using KeePassLib;
using KeePassLib.Security;
using KeePassPasskey.Passkey;
using KeePassPasskey.Storage;
using KeePassPasskey.UI;
using KeePassPasskeyShared.Localization;
using KeePassPasskeyShared.Passkey;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class PasskeyAlgorithmLabelTests
{
	public static TheoryData<PasskeyAlgorithm> Algorithms => PasskeyKeysTests.Algorithms;

	[Theory]
	[MemberData(nameof(Algorithms))]
	public void Describe_GeneratedKey_NamesAlgorithm(PasskeyAlgorithm alg)
	{
		var (privateKey, _) = PasskeyKeys.GenerateKeyPair(alg);

		string expected = alg == PasskeyAlgorithm.RS256 ? "RS256 (3072)" : alg.DisplayName();
		Assert.Equal(expected, PasskeyAlgorithmLabel.Describe(privateKey));
	}

	// Everything after the first base64 line is cut off: the label must come from the header alone.
	[Theory]
	[MemberData(nameof(Algorithms))]
	public void Describe_KeyCutAfterHeader_NamesAlgorithm(PasskeyAlgorithm alg)
	{
		var (privateKey, _) = PasskeyKeys.GenerateKeyPair(alg);
		string firstLine = privateKey.ReadString().Split('\n')[1].TrimEnd('\r');
		var cut = new ProtectedString(true, "-----BEGIN PRIVATE KEY-----\n" + firstLine + "\n-----END PRIVATE KEY-----");

		Assert.Equal(PasskeyAlgorithmLabel.Describe(privateKey), PasskeyAlgorithmLabel.Describe(cut));
	}

	[Theory]
	[InlineData(PasskeyAlgorithm.MLDSA44, MLDsaPrivateKeyParameters.Format.EncodingOnly)]
	[InlineData(PasskeyAlgorithm.MLDSA87, MLDsaPrivateKeyParameters.Format.SeedAndEncoding)]
	public void Describe_ForeignMLDsaForms_NamesAlgorithm(PasskeyAlgorithm alg, MLDsaPrivateKeyParameters.Format format)
	{
		var (privateKey, _) = PasskeyKeys.GenerateKeyPair(alg);
		var key = ((MLDsaPrivateKeyParameters)ReadPem(privateKey.ReadString())).WithPreferredFormat(format);
		var foreign = ToPkcs8(key);

		Assert.Equal(alg.DisplayName(), PasskeyAlgorithmLabel.Describe(foreign));
	}

	[Fact]
	public void Describe_KeysOfOtherTools_NameAlgorithm()
	{
		Assert.Equal("EdDSA", PasskeyAlgorithmLabel.Describe(new ProtectedString(true, PasskeyKeysTests.Rfc8410Ed25519Pem)));
		Assert.Equal("ES256", PasskeyAlgorithmLabel.Describe(new ProtectedString(true, PasskeyKeysTests.OpenSslSec1P256Pem)));
		Assert.Equal("RS256 (2048)", PasskeyAlgorithmLabel.Describe(new ProtectedString(true, PasskeyKeysTests.OpenSslPkcs1RsaPem)));
		Assert.Equal("RS256 (2048)", PasskeyAlgorithmLabel.Describe(ToPkcs8(ReadPem(PasskeyKeysTests.OpenSslPkcs1RsaPem))));
	}

	[Theory]
	[InlineData(PasskeyKeysTests.OpenSslSec1Secp256k1Pem)]
	[InlineData(PasskeyKeysTests.OpenSslEncryptedSec1Pem)]
	[InlineData("-----BEGIN PRIVATE KEY-----\nMAMCAQ==\n-----END PRIVATE KEY-----")]
	[InlineData("-----BEGIN DSA PRIVATE KEY-----\nMAMCAQA=\n-----END DSA PRIVATE KEY-----")]
	[InlineData("not a key")]
	public void Describe_UnusableKey_ShowsUnknown(string pem)
	{
		Assert.Equal(Strings.KeePass_Algorithm_Unknown, PasskeyAlgorithmLabel.Describe(new ProtectedString(true, pem)));
	}

	[Fact]
	public void GetCellData_EntryWithoutPasskey_IsEmpty()
	{
		var column = new PasskeyAlgorithmColumn();

		Assert.Equal(string.Empty, column.GetCellData(PasskeyAlgorithmColumn.ColumnName, new PwEntry(true, true)));
	}

	[Fact]
	public void GetCellData_EntryWithPasskey_NamesAlgorithm()
	{
		var column = new PasskeyAlgorithmColumn();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(PasskeyEntryStorage.FieldPrivateKey, PasskeyKeys.GenerateKeyPair(PasskeyAlgorithm.EdDSA).privateKey);

		Assert.Equal("EdDSA", column.GetCellData(PasskeyAlgorithmColumn.ColumnName, entry));
		Assert.Equal(string.Empty, column.GetCellData("Other", entry));
	}

	[Fact]
	public void GetCellData_KeyReplaced_ShowsNewAlgorithm()
	{
		var column = new PasskeyAlgorithmColumn();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(PasskeyEntryStorage.FieldPrivateKey, PasskeyKeys.GenerateKeyPair(PasskeyAlgorithm.EdDSA).privateKey);
		column.GetCellData(PasskeyAlgorithmColumn.ColumnName, entry);

		entry.Strings.Set(PasskeyEntryStorage.FieldPrivateKey, PasskeyKeys.GenerateKeyPair(PasskeyAlgorithm.ES256).privateKey);

		Assert.Equal("ES256", column.GetCellData(PasskeyAlgorithmColumn.ColumnName, entry));
	}

	private static AsymmetricKeyParameter ReadPem(string pem)
	{
		object obj = new PemReader(new StringReader(pem)).ReadObject();
		return obj is AsymmetricCipherKeyPair pair ? pair.Private : (AsymmetricKeyParameter)obj;
	}

	private static ProtectedString ToPkcs8(AsymmetricKeyParameter key)
		=> new ProtectedString(true, PrivateKeyPem.EncodePem(PrivateKeyInfoFactory.CreatePrivateKeyInfo(key).GetEncoded(), PrivateKeyPem.Pkcs8Label));
}
