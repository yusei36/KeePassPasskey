// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Reflection;
using System.Text.RegularExpressions;
using System.Windows.Input;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Ipc;

namespace KeePassPasskeyProvider.App.ViewModel;

public sealed partial class DiagnosticsViewModel : ObservableObject, IDisposable
{
	[ObservableProperty] public partial string? ServerVersion { get; set; }
	[ObservableProperty] public partial PingStatus PingStatus { get; set; }
	public ICommand RegisterCommand { get; }
	public ICommand UnregisterCommand { get; }
	public ICommand OpenPasskeySettingsCommand => ProviderCommands.OpenPasskeySettingsCommand;
	public LogViewModel LogPanel { get; } = new LogViewModel();

	public string ServerVersionShort => ServerVersion != null ? ShortenVersion(ServerVersion) : "";
	public bool IsServerVersionAvailable => ServerVersion != null;
	public bool IsServerVersionNotAvailable => ServerVersion is null;
	public bool IsIncompatibleVersion => PingStatus == KeePassPasskeyShared.Ipc.PingStatus.IncompatibleVersion;
	public string IncompatibleVersionMessage =>
		Localizer.Format(Strings.App_Diagnostics_IncompatibleVersion_Message, Util.Notifier.VersionMismatchBody(ClientVersion, ServerVersion));

	public bool IsVersionMismatch =>
		PingStatus == KeePassPasskeyShared.Ipc.PingStatus.Ready && ProductVersionsDiffer(ServerVersion);
	public string VersionMismatchMessage => VersionDifferenceMessage(ServerVersion);

	internal static string VersionDifferenceMessage(string? pluginVersion) =>
		Localizer.Format(Strings.App_Diagnostics_VersionMismatch_Message,
			PipeConstants.StripBuildMetadata(ClientVersion), PipeConstants.StripBuildMetadata(pluginVersion ?? ""));

	internal static bool ProductVersionsDiffer(string? pluginVersion)
		=> pluginVersion != null
		   && PipeConstants.StripBuildMetadata(ClientVersion) != PipeConstants.StripBuildMetadata(pluginVersion);

	public static string ClientVersion => _appVersion;
	public static string ClientVersionShort => ShortenVersion(_appVersion);
	public static string ClientVersionWithChannel => $"{ClientVersion} ({Authenticator.PluginConstants.ChannelDisplayName})";

	public static string PrfStatus => Authenticator.Prf.PrfSupport.IsPlatformReady
		? Strings.App_Diagnostics_Prf_Supported
		: Localizer.Format(Strings.App_Diagnostics_Prf_NeedsUpdate, Authenticator.Prf.PrfSupport.WebAuthnVersion);

	partial void OnServerVersionChanged(string? value)
	{
		OnPropertyChanged(nameof(ServerVersionShort));
		OnPropertyChanged(nameof(IsServerVersionAvailable));
		OnPropertyChanged(nameof(IsServerVersionNotAvailable));
		OnPropertyChanged(nameof(IncompatibleVersionMessage));
		OnPropertyChanged(nameof(IsVersionMismatch));
		OnPropertyChanged(nameof(VersionMismatchMessage));
	}

	partial void OnPingStatusChanged(PingStatus value)
	{
		OnPropertyChanged(nameof(IsIncompatibleVersion));
		OnPropertyChanged(nameof(IsVersionMismatch));
	}

	internal DiagnosticsViewModel(ICommand register, ICommand unregister)
	{
		RegisterCommand = register;
		UnregisterCommand = unregister;
	}

	public void Dispose() => LogPanel.Dispose();

	[RelayCommand]
	private async Task CopyToClipboard(string? text)
	{
		if (text is null) return;
		await Application.CopyToClipboardAsync(text);
	}

	/// <summary>
	/// Registration is deliberately left alone: this page has its own Register button, so syncing
	/// must not quietly undo an Unregister.
	/// </summary>
	[RelayCommand]
	private async Task SyncCredentials()
	{
		await Task.Run(() => Authenticator.CredentialCache.SyncToWindowsCache(
			Authenticator.PluginConstants.KeePassPasskeyProviderClsid));
	}

	[RelayCommand]
	private async Task DumpCredentials()
	{
		// Off the UI thread: this talks to KeePass over the pipe and can sit on its timeout.
		await Task.Run(() => Authenticator.CredentialCache.DumpCredentials(
			Authenticator.PluginConstants.KeePassPasskeyProviderClsid,
			line => Log.Info(line, nameof(DumpCredentials))));
	}

	[RelayCommand]
	private async Task ClearCredentials()
	{
		await Task.Run(() => Authenticator.CredentialCache.ClearWindowsCache(
			Authenticator.PluginConstants.KeePassPasskeyProviderClsid));
	}

	private static string ShortenVersion(string v)
		=> Regex.Replace(v, @"\+([0-9a-f]{8})[0-9a-f]+", "+$1", RegexOptions.IgnoreCase);

	private static readonly string _appVersion =
			(Assembly.GetEntryAssembly()
			?.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
			?.InformationalVersion ?? "?");
}
