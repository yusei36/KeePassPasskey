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
	// One logo in both themes: the one users know from the project, the light one for Debug to tell it apart.
#if DEBUG && STORE
	private static readonly string Logo = Load("logo-store-light.svg");
#elif DEBUG
	private static readonly string Logo = Load("logo-light.svg");
#elif STORE
	private static readonly string Logo = Load("logo-store.svg");
#else
	private static readonly string Logo = Load("logo.svg");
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
