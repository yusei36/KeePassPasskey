// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;

namespace KeePassPasskey.Storage;

// A prerelease ranks below its final release, so a final release runs its migrations again for preview users.
internal readonly struct SettingsVersion : IComparable<SettingsVersion>
{
	private readonly Version _number;
	private readonly bool _prerelease;

	private SettingsVersion(Version number, bool prerelease)
	{
		_number = number;
		_prerelease = prerelease;
	}

	internal static SettingsVersion? Parse(string version)
	{
		if (string.IsNullOrEmpty(version)) return null;
		int plus = version.IndexOf('+');
		if (plus >= 0) version = version.Substring(0, plus);
		int dash = version.IndexOf('-');
		string numeric = dash >= 0 ? version.Substring(0, dash) : version;
		if (!Version.TryParse(numeric, out var v)) return null;
		// System.Version ranks "2.0" below "2.0.0".
		return new SettingsVersion(
			new Version(v.Major, v.Minor, Math.Max(v.Build, 0), Math.Max(v.Revision, 0)), dash >= 0);
	}

	public int CompareTo(SettingsVersion other)
	{
		int c = _number.CompareTo(other._number);
		if (c != 0) return c;
		return _prerelease == other._prerelease ? 0 : _prerelease ? -1 : 1;
	}

	internal bool IsPrerelease => _prerelease;
}
