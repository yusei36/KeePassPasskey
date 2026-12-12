// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using KeePass.Plugins;
using KeePassPasskey.Storage;
using KeePassPasskey.UI;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Localization;
using KeePassPasskeyShared.Update;
using Newtonsoft.Json.Linq;

namespace KeePassPasskey.Update;

/// <summary>
/// Offers to replace the loaded plugin DLL with the newer one bundled in the installed provider
/// package. The provider updates itself while the plugin does not, so without this the two halves
/// drift apart until a passkey operation fails.
/// </summary>
internal sealed class PluginUpdateChecker : IDisposable
{
	private readonly IPluginHost _host;
	private readonly SettingsStorage _settingsStorage;
	private bool _checked;

	internal PluginUpdateChecker(IPluginHost host, SettingsStorage settingsStorage)
	{
		_host = host;
		_settingsStorage = settingsStorage;

		if (_host.MainWindow != null)
			_host.MainWindow.Shown += OnMainWindowShown;
	}

	public void Dispose()
	{
		if (_host.MainWindow != null)
			_host.MainWindow.Shown -= OnMainWindowShown;
	}

	private void OnMainWindowShown(object sender, EventArgs e)
	{
		_host.MainWindow.Shown -= OnMainWindowShown;

		// Queued so the prompt lands after KeePass's own startup work, master key dialog included.
		_host.MainWindow.BeginInvoke(new Action(() => Check(false)));
	}

	/// <summary>Runs the check. <paramref name="force"/> ignores the setting and the skipped version.</summary>
	internal void Check(bool force)
	{
		try
		{
			if (_checked && !force) return;
			_checked = true;

			var settings = _settingsStorage.Load();
			if (!settings.CheckForPluginUpdates && !force)
				return;

			string targetDirectory = PluginLocation.DirectoryPath;
			string installedVersion = PluginLocation.InstalledVersion;
			if (targetDirectory == null || installedVersion == null)
			{
				Log.Debug("Plugin update check skipped: plugin location unknown");
				if (force) ReportNoUpdate(Strings.KeePass_NoUpdate_PluginNotLocated);
				return;
			}

			var package = ProviderPackageLocator.FindNewestBundledPlugin(m => Log.Warn(m));
			string availableVersion = package?.BundledPluginVersion;
			if (availableVersion == null)
			{
				Log.Debug("Plugin update check: no installed package includes a plugin");
				if (force) ReportNoUpdate(Strings.KeePass_NoUpdate_AppNotInstalled);
				return;
			}

			int order = PipeConstants.CompareProductVersions(availableVersion, installedVersion);
			if (order <= 0)
			{
				if (force) ReportNoUpdate(order == 0
					? Localizer.Format(Strings.KeePass_NoUpdate_AlreadyNewest, Short(installedVersion))
					: Localizer.Format(Strings.KeePass_NoUpdate_PluginNewer, Short(installedVersion), Short(availableVersion)));
				return;
			}

			if (!force && SameVersion(availableVersion, _settingsStorage.LoadSkippedPluginVersion()))
			{
				Log.Debug("Plugin update " + availableVersion + " skipped by the user");
				return;
			}

			Prompt(package, new PluginUpdateInfo
			{
				InstalledVersion = installedVersion,
				AvailableVersion = availableVersion,
				ChannelDisplayName = package.ChannelDisplayName,
				PackagePath = package.InstallPath,
				TargetDirectory = targetDirectory,
			});
		}
		catch (Exception ex)
		{
			Log.Warn("Plugin update check failed: " + ex.Message);
		}
	}

	private void Prompt(ProviderPackage package, PluginUpdateInfo info)
	{
		Log.Info("Offering plugin update " + info.InstalledVersion + " -> " + info.AvailableVersion
			+ " from " + package.PackageFamilyName);

		var choice = PluginUpdatePrompt.ShowUpdate(info, _host.MainWindow, out bool neverCheck);

		// The checkbox rides along with whichever button was pressed, so it is answered on its own.
		if (neverCheck)
		{
			_settingsStorage.Merge(new JObject { [SettingsStorage.CheckForPluginUpdatesKey] = false });
		}

		if (choice == PluginUpdateChoice.SkipThisVersion)
			_settingsStorage.SaveSkippedPluginVersion(info.AvailableVersion);

		if (choice != PluginUpdateChoice.Update)
			return;

		while (true)
		{
			var outcome = Install(package, info);
			Log.Info("Plugin update result: " + outcome.Result
				+ (outcome.Elevated ? " (elevated)" : "")
				+ (outcome.Error != null ? " - " + outcome.Error : ""));

			if (outcome.Success)
			{
				if (PluginUpdatePrompt.ShowRestart(info, _host.MainWindow))
					Restart();
				return;
			}

			if (!PluginUpdatePrompt.ShowFailure(outcome, info, _host.MainWindow))
				return;
		}
	}

	// No dialog is on screen while this runs, so the wait cursor is the only sign of progress.
	private PluginInstallOutcome Install(ProviderPackage package, PluginUpdateInfo info)
	{
		_host.MainWindow.UseWaitCursor = true;
		try
		{
			return PluginInstallLauncher.Install(
				package.BundledPluginDllPath, info.TargetDirectory, package.InstallScriptPath);
		}
		finally
		{
			_host.MainWindow.UseWaitCursor = false;
		}
	}

	// KeePass forwards a second instance to the running one and exits it, so the new process can
	// only be started once this one is on its way out.
	private void Restart()
	{
		System.Windows.Forms.FormClosedEventHandler handler = null;
		handler = (s, e) =>
		{
			_host.MainWindow.FormClosed -= handler;
			KeePass.Util.WinUtil.Restart();
		};
		_host.MainWindow.FormClosed += handler;
		_host.MainWindow.Close();

		// A refused close (unsaved changes, minimize to tray) must not leave a later exit restarting.
		if (!_host.MainWindow.IsDisposed)
			_host.MainWindow.FormClosed -= handler;
	}

	private static void ReportNoUpdate(string message) =>
		KeePassLib.Utility.MessageService.ShowInfo(Strings.KeePass_NoUpdate_Title, message);

	private static string Short(string version) => PipeConstants.StripBuildMetadata(version);

	private static bool SameVersion(string a, string b) =>
		!string.IsNullOrEmpty(b) &&
		string.Equals(PipeConstants.StripBuildMetadata(a), PipeConstants.StripBuildMetadata(b),
			StringComparison.OrdinalIgnoreCase);
}
