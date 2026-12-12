// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Reflection;
using System.Security.Principal;

namespace KeePassPasskeyShared.Ipc;

public static class PipeConstants
{
#if DEBUG
	private const string BaseName = "keepass-passkey-provider-dev";
#else
	private const string BaseName = "keepass-passkey-provider";
#endif

	/// <summary>
	/// Pipe names are machine-wide, not per session, so the user SID keeps the pipes of users
	/// signed in at the same time (fast user switching) apart. Plugin and provider run as the
	/// same user and therefore derive the same name.
	/// </summary>
	public static readonly string PipeName = BaseName + "-" + WindowsIdentity.GetCurrent().User.Value;

	/// <summary>
	/// Name used by plugins up to 1.4.x. The plugin also claims it when free, so an older provider keeps
	/// reaching a newer plugin. The client tries <see cref="PipeName"/> first and falls back to this one.
	/// </summary>
	public const string LegacyPipeName = BaseName;

	/// <summary>
	/// Frozen at 1 and never checked. Still sent on the ping because plugins up to 1.8 compare it exactly.
	/// Compatibility is decided by <see cref="MinPeerVersion"/>.
	/// </summary>
	public const int ProtocolVersion = 1;

	/// <summary>Oldest app or plugin version this build works with. When to raise it: AGENTS.md, "Versioning".</summary>
	public const string MinPeerVersion = "1.4.0";

	public static readonly string Version =
		Assembly.GetExecutingAssembly()
			.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
			?.InformationalVersion ?? "unknown";

	/// <summary>Removes SemVer build metadata (everything from the first '+') from a version string.</summary>
	public static string StripBuildMetadata(string version)
	{
		if (string.IsNullOrEmpty(version)) return version;
		var plus = version.IndexOf('+');
		return plus >= 0 ? version.Substring(0, plus) : version;
	}

	/// <summary>
	/// Orders two product version strings; 0 when either numeric part does not parse.
	/// When the numeric parts are equal, a pre-release (e.g. "1.4.0-rc1") is older than the
	/// matching final release ("1.4.0"), so the older side can still be identified.
	/// </summary>
	public static int CompareProductVersions(string a, string b)
	{
		var va = ParseNumericVersion(a);
		var vb = ParseNumericVersion(b);
		if (va == null || vb == null) return 0;
		var numeric = va.CompareTo(vb);
		return numeric != 0 ? numeric : ComparePreRelease(PreReleaseTag(a), PreReleaseTag(b));
	}

	/// <summary>
	/// Compares the numeric part only, so previews and Debug builds of the floor version pass.
	/// A missing or unparseable version is below the floor.
	/// </summary>
	public static bool IsBelowPeerFloor(string peerVersion)
	{
#if DEBUG
		if (System.Environment.GetEnvironmentVariable("KPP_IGNORE_PEER_FLOOR") == "1") return false;
#endif
		var peer = ParseNumericVersion(peerVersion);
		return peer == null || Normalize(peer) < Normalize(ParseNumericVersion(MinPeerVersion));
	}

	// System.Version ranks "1.4" below "1.4.0", so missing parts are compared as 0.
	private static System.Version Normalize(System.Version v)
		=> new System.Version(v.Major, v.Minor, System.Math.Max(v.Build, 0), System.Math.Max(v.Revision, 0));

	private static System.Version ParseNumericVersion(string version)
	{
		if (string.IsNullOrEmpty(version)) return null;
		var s = StripBuildMetadata(version);
		var dash = s.IndexOf('-');
		if (dash >= 0) s = s.Substring(0, dash);
		if (s.IndexOf('.') < 0) s += ".0";
		return System.Version.TryParse(s, out var v) ? v : null;
	}

	/// <summary>The SemVer pre-release tag (between '-' and '+'), or "" for a final release.</summary>
	private static string PreReleaseTag(string version)
	{
		var s = StripBuildMetadata(version ?? "");
		var dash = s.IndexOf('-');
		return dash >= 0 ? s.Substring(dash + 1) : "";
	}

	/// <summary>SemVer precedence: a final release outranks any pre-release; otherwise ordinal.</summary>
	private static int ComparePreRelease(string a, string b)
	{
		if (a == b) return 0;
		if (a.Length == 0) return 1;   // a is final, b is pre-release  -> a newer
		if (b.Length == 0) return -1;  // b is final, a is pre-release  -> a older
		return System.Math.Sign(string.CompareOrdinal(a, b));
	}
}
