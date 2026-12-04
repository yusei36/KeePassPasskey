// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Reflection;

namespace KeePassPasskeyProvider.Authenticator;

/// <summary>
/// Loads the embedded SVG logo registered for both Windows themes.
/// Returned strings are base64-encoded UTF-8 SVG, as required by
/// WebAuthNPluginAddAuthenticator (pwszLightThemeLogoSvg / pwszDarkThemeLogoSvg).
/// </summary>
internal static class LogoResources
{
	// One logo in both themes: the dark one users know from the project, the light one for Debug to tell it apart.
#if DEBUG
	private const string Variant = "light";
#else
	private const string Variant = "dark";
#endif
#if STORE
	private static readonly string Logo = Load($"logo-store-{Variant}.svg");
#else
	private static readonly string Logo = Load($"logo-{Variant}.svg");
#endif

	public static string LightThemeSvg => Logo;
	public static string DarkThemeSvg => Logo;

	private static string Load(string fileName)
	{
		var asm = Assembly.GetExecutingAssembly();
		using Stream stream = asm.GetManifestResourceStream(
			$"KeePassPasskeyProvider.Resources.{fileName}")!;
		using var ms = new MemoryStream();
		stream.CopyTo(ms);
		return Convert.ToBase64String(ms.ToArray());
	}
}
