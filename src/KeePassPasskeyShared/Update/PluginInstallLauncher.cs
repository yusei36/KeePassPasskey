// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using KeePassPasskeyShared.Localization;

namespace KeePassPasskeyShared.Update;

public sealed class PluginInstallOutcome
{
	public PluginInstallResult Result { get; set; }
	public string Error { get; set; }

	/// <summary>The elevation prompt was dismissed, which is a decision rather than a failure.</summary>
	public bool Cancelled { get; set; }

	public bool Elevated { get; set; }

	public bool Success => Result == PluginInstallResult.Success;
}

/// <summary>
/// Runs an install or removal, elevating only when the direct write is denied, so portable and
/// per-user KeePass installs never see a UAC prompt.
///
/// Elevation runs <c>InstallPlugin.bat</c> from the package through <c>cmd.exe</c>, because Windows
/// cannot run a packaged executable elevated at all. System32 and the package are the only locations
/// here that are not user-writable, so a staged copy of our own exe would be an escalation hole.
/// </summary>
public static class PluginInstallLauncher
{
	/// <summary>Where the script sits inside the provider package, relative to the install root.</summary>
	public const string ScriptRelativePath = @"KeePassPasskeyProvider\InstallPlugin.bat";

	/// <summary>Where the plugin sits inside the provider package, relative to the install root.</summary>
	public const string PluginFolderRelativePath = "KeePassPasskeyPlugin";

	public static PluginInstallOutcome Install(string sourceDll, string targetDirectory, string scriptPath)
	{
		var result = PluginInstaller.Install(sourceDll, targetDirectory, out string error);
		if (result != PluginInstallResult.AccessDenied)
			return new PluginInstallOutcome { Result = result, Error = error };

		return RunElevated(scriptPath, "install", targetDirectory);
	}

	public static PluginInstallOutcome Remove(string targetDirectory, string scriptPath)
	{
		var result = PluginInstaller.Remove(targetDirectory, out string error);
		if (result != PluginInstallResult.AccessDenied)
			return new PluginInstallOutcome { Result = result, Error = error };

		return RunElevated(scriptPath, "remove", targetDirectory);
	}

	private static PluginInstallOutcome RunElevated(string scriptPath, string action, string targetDirectory)
	{
		if (string.IsNullOrEmpty(scriptPath) || !File.Exists(scriptPath))
		{
			return new PluginInstallOutcome
			{
				Result = PluginInstallResult.SourceMissing,
				Error = Localizer.Format(Strings.Common_Install_Error_ScriptNotFound, scriptPath),
			};
		}

		if (IsUnsafeElevatedTarget(targetDirectory))
		{
			return new PluginInstallOutcome
			{
				Result = PluginInstallResult.TargetInvalid,
				Error = Strings.Common_Install_Error_NotKeePassFolder,
			};
		}

		try
		{
			var process = Process.Start(new ProcessStartInfo
			{
				FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"),
				Arguments = BuildElevatedArguments(scriptPath, action, targetDirectory),
				UseShellExecute = true,
				Verb = "runas",
				WindowStyle = ProcessWindowStyle.Hidden,
			});
			process.WaitForExit();

			var result = (PluginInstallResult)process.ExitCode;
			return new PluginInstallOutcome
			{
				Result = result,
				Elevated = true,
				Error = result == PluginInstallResult.Success ? null : DescribeExitCode(result),
			};
		}
		catch (Win32Exception ex) when (ex.NativeErrorCode == ERROR_CANCELLED)
		{
			return new PluginInstallOutcome
			{
				Result = PluginInstallResult.AccessDenied,
				Cancelled = true,
				Elevated = true,
			};
		}
		catch (Exception ex)
		{
			return new PluginInstallOutcome
			{
				Result = PluginInstallResult.Failed,
				Elevated = true,
				Error = ex.Message,
			};
		}
	}

	private static string DescribeExitCode(PluginInstallResult result)
	{
		switch (result)
		{
			case PluginInstallResult.AccessDenied:
				return Strings.Common_Install_Error_AccessDenied;
			case PluginInstallResult.SourceMissing:
				return Strings.Common_Install_Error_NoBundledPlugin;
			case PluginInstallResult.TargetInvalid:
				return Strings.Common_Install_Error_NotKeePassFolder;
			default:
				return Strings.Common_Install_Error_WriteFailed;
		}
	}

	// /d and /v:off: no startup command, no delayed expansion.
	internal static string BuildElevatedArguments(string scriptPath, string action, string targetDirectory) =>
		"/d /v:off /c \"\"" + scriptPath + "\" " + action + " \"" + targetDirectory + "\"\"";

	// A lone '%' passes through literally; a '%...%' pair would be expanded, and '"' cannot occur in a real path.
	internal static bool IsUnsafeElevatedTarget(string path) =>
		!string.IsNullOrEmpty(path)
		&& (path.Contains('"') || path.Count(c => c == '%') > 1);

	private const int ERROR_CANCELLED = 1223;
}
