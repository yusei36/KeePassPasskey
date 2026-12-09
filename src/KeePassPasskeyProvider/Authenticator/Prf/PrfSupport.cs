// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using KeePassPasskeyShared;

namespace KeePassPasskeyProvider.Authenticator.Prf;

/// <summary>
/// Whether this Windows build passes PRF results back to the website. Older webauthn.dll builds
/// accept them and drop them silently.
/// </summary>
internal static class PrfSupport
{
	private const int MinimumBuild = 26100;
	private const int MinimumRevision = 9549;

	private static readonly Lazy<(bool ready, string version)> State = new(Detect);

	internal static bool IsPlatformReady => State.Value.ready;

	internal static string WebAuthnVersion => State.Value.version;

	// The numeric file version, never the FileVersion string: that one can come from the .mui and be newer.
	private static (bool, string) Detect()
	{
		try
		{
			int build, revision;
#if DEBUG
			var fake = Environment.GetEnvironmentVariable("KPP_FAKE_WEBAUTHN_VERSION");
			if (!string.IsNullOrEmpty(fake) && Version.TryParse(fake, out var fakeVersion))
			{
				build = fakeVersion.Build;
				revision = fakeVersion.Revision;
				return (IsReady(build, revision), fakeVersion.ToString());
			}
#endif
			var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "webauthn.dll");
			var info = FileVersionInfo.GetVersionInfo(path);
			build = info.FileBuildPart;
			revision = info.FilePrivatePart;
			string version = $"{info.FileMajorPart}.{info.FileMinorPart}.{build}.{revision}";
			return (IsReady(build, revision), version);
		}
		catch (Exception ex)
		{
			Log.Warn($"Could not read the webauthn.dll version: {ex.Message}");
			return (false, "unknown");
		}
	}

	internal static bool IsReady(int build, int revision)
		=> build > MinimumBuild || (build == MinimumBuild && revision >= MinimumRevision);
}
