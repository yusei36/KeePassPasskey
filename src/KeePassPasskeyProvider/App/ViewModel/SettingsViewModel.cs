// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.ComponentModel;
using Avalonia.Styling;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Settings;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyProvider.App.Utils;
using KeePassPasskeyProvider.Util;

namespace KeePassPasskeyProvider.App.ViewModel;

public sealed partial class SettingsViewModel : ObservableObject
{
	[ObservableProperty]
	[NotifyPropertyChangedFor(nameof(IsSaveToExistingEntryAvailable))]
	[NotifyPropertyChangedFor(nameof(RegistrationWindowsHello))]
	[NotifyPropertyChangedFor(nameof(RegistrationPrompt))]
	[NotifyPropertyChangedFor(nameof(IsRegistrationSilent))]
	public partial UserVerificationMode RegistrationVerification { get; set; }
	[ObservableProperty]
	[NotifyPropertyChangedFor(nameof(SignInWindowsHello))]
	[NotifyPropertyChangedFor(nameof(SignInPrompt))]
	[NotifyPropertyChangedFor(nameof(IsSignInSilent))]
	public partial UserVerificationMode SignInVerification { get; set; }
	[ObservableProperty] public partial bool SkipWindowsHelloAfterUnlock { get; set; }
	[ObservableProperty] public partial bool UseLegacyNotificationPrompts { get; set; }
	[ObservableProperty] public partial bool ShowErrorNotifications { get; set; }
	[ObservableProperty] public partial bool AddPasskeyTag { get; set; }
	[ObservableProperty] public partial bool SaveToExistingEntry { get; set; }
	[ObservableProperty] public partial string EntryTitleTemplate { get; set; } = "";
	[ObservableProperty] public partial bool ResolveTitlePlaceholders { get; set; }
	[ObservableProperty] public partial PasskeyEntryGroupMode NewEntryGroupMode { get; set; }
	[ObservableProperty] public partial ExcludeCredentialCheckMode ExcludeCredentialCheckMode { get; set; }
	[ObservableProperty]
	[NotifyPropertyChangedFor(nameof(IsAlgorithmOrderEditable))]
	public partial AlgorithmSelectionMode AlgorithmSelectionMode { get; set; }
	public ObservableCollection<AlgorithmPreferenceViewModel> AlgorithmPreferences { get; } = [];
	public bool IsAlgorithmOrderEditable => AlgorithmSelectionMode == AlgorithmSelectionMode.PreferenceOrder;
	[ObservableProperty] public partial double NotificationTimeoutSeconds { get; set; }
	[ObservableProperty] public partial LogLevel LogLevel { get; set; }
	[ObservableProperty] public partial bool SyncCredentialsToWindows { get; set; }
	[ObservableProperty] public partial bool CheckForPluginUpdates { get; set; }
	[ObservableProperty] public partial double StatusRefreshIntervalSeconds { get; set; }
	[ObservableProperty] public partial bool NewPasskeyBackupEligible { get; set; }
	[ObservableProperty] public partial bool NewPasskeyBackupState { get; set; }
	[ObservableProperty] public partial bool CreatePrfSecret { get; set; }
	public bool IsSaveToExistingEntryAvailable => RegistrationVerification.HasFlag(UserVerificationMode.Notification);

	// One toggle per flag, with the enum staying the stored value.
	public bool RegistrationWindowsHello
	{
		get => RegistrationVerification.HasFlag(UserVerificationMode.WindowsHello);
		set => RegistrationVerification = WithFlag(RegistrationVerification, UserVerificationMode.WindowsHello, value);
	}

	public bool RegistrationPrompt
	{
		get => RegistrationVerification.HasFlag(UserVerificationMode.Notification);
		set => RegistrationVerification = WithFlag(RegistrationVerification, UserVerificationMode.Notification, value);
	}

	public bool SignInWindowsHello
	{
		get => SignInVerification.HasFlag(UserVerificationMode.WindowsHello);
		set => SignInVerification = WithFlag(SignInVerification, UserVerificationMode.WindowsHello, value);
	}

	public bool SignInPrompt
	{
		get => SignInVerification.HasFlag(UserVerificationMode.Notification);
		set => SignInVerification = WithFlag(SignInVerification, UserVerificationMode.Notification, value);
	}

	public bool IsRegistrationSilent => RegistrationVerification == UserVerificationMode.None;
	public bool IsSignInSilent => SignInVerification == UserVerificationMode.None;


	private static UserVerificationMode WithFlag(UserVerificationMode mode, UserVerificationMode flag, bool on)
		=> on ? mode | flag : mode & ~flag;

	// BS implies BE: turning eligibility off forces synced off.
	partial void OnNewPasskeyBackupEligibleChanged(bool value)
	{
		if (!value) NewPasskeyBackupState = false;
	}

	[RelayCommand]
	private void MoveAlgorithmUp(AlgorithmPreferenceViewModel item) => MoveAlgorithm(item, -1);

	[RelayCommand]
	private void MoveAlgorithmDown(AlgorithmPreferenceViewModel item) => MoveAlgorithm(item, +1);

	private void MoveAlgorithm(AlgorithmPreferenceViewModel item, int offset)
	{
		int from = AlgorithmPreferences.IndexOf(item);
		int to = from + offset;
		if (from < 0 || to < 0 || to >= AlgorithmPreferences.Count) return;
		AlgorithmPreferences.Move(from, to);
		UpdateAlgorithmStates();
		CheckForUnsavedChanges();
	}

	[RelayCommand]
	private void ResetAlgorithms()
	{
		var defaults = new KeePassPasskeySettings();
		AlgorithmSelectionMode = defaults.AlgorithmSelectionMode;
		LoadAlgorithmPreferences(defaults.AlgorithmPreferences);
		CheckForUnsavedChanges();
	}

	private void LoadAlgorithmPreferences(IEnumerable<AlgorithmPreference> stored)
	{
		foreach (var item in AlgorithmPreferences)
			item.PropertyChanged -= OnAlgorithmPreferenceChanged;
		AlgorithmPreferences.Clear();
		foreach (var p in AlgorithmPreference.Sanitize(stored))
		{
			var item = new AlgorithmPreferenceViewModel(p.Algorithm, p.Enabled);
			item.PropertyChanged += OnAlgorithmPreferenceChanged;
			AlgorithmPreferences.Add(item);
		}
		UpdateAlgorithmStates();
	}

	private void OnAlgorithmPreferenceChanged(object? sender, PropertyChangedEventArgs e)
	{
		if (e.PropertyName != nameof(AlgorithmPreferenceViewModel.Enabled)) return;
		UpdateAlgorithmStates();
		if (!_isLoading) CheckForUnsavedChanges();
	}

	private void UpdateAlgorithmStates()
	{
		int enabledCount = AlgorithmPreferences.Count(p => p.Enabled);
		for (int i = 0; i < AlgorithmPreferences.Count; i++)
		{
			var item = AlgorithmPreferences[i];
			item.CanToggle = !(item.Enabled && enabledCount == 1);
			item.CanMoveUp = i > 0;
			item.CanMoveDown = i < AlgorithmPreferences.Count - 1;
		}
	}

	// Spoofed AAGUID. Device-local (AuthenticatorSettingsStore), not part of the KeePass-synced
	// settings, so it has its own apply-and-re-register action instead of the shared Save button.
	[ObservableProperty] public partial string SpoofAaguid { get; set; } = "";
	[ObservableProperty] public partial bool IsApplyingAaguid { get; set; }
	[ObservableProperty] public partial string SpoofAaguidStatus { get; set; } = "";
	[ObservableProperty] public partial bool IsAaguidSpoofingAllowed { get; set; } = true;
	private string? _storedSpoofAaguid;

	public bool IsSpoofAaguidValid => string.IsNullOrWhiteSpace(SpoofAaguid) || Guid.TryParse(SpoofAaguid, out _);
	public string? SpoofAaguidError => IsSpoofAaguidValid ? null : Strings.App_Settings_Aaguid_Invalid;
	public bool HasAaguidChanges => NormalizeAaguid(SpoofAaguid) != NormalizeAaguid(_storedSpoofAaguid);
	public bool CanApplyAaguid => IsSpoofAaguidValid && HasAaguidChanges && !IsApplyingAaguid;
	public string DefaultAaguidText => Authenticator.AuthenticatorIdentity.DefaultAaguid.ToString();

	private static string NormalizeAaguid(string? value) =>
		Authenticator.AuthenticatorIdentity.TryParseStoredAaguid(value, out Guid g) ? g.ToString() : "";

	partial void OnSpoofAaguidChanged(string value)
	{
		SpoofAaguidStatus = "";
		OnPropertyChanged(nameof(IsSpoofAaguidValid));
		OnPropertyChanged(nameof(SpoofAaguidError));
		OnPropertyChanged(nameof(HasAaguidChanges));
		OnPropertyChanged(nameof(CanApplyAaguid));
		ApplyAaguidCommand.NotifyCanExecuteChanged();
	}

	partial void OnIsApplyingAaguidChanged(bool value)
	{
		OnPropertyChanged(nameof(CanApplyAaguid));
		ApplyAaguidCommand.NotifyCanExecuteChanged();
	}

	[RelayCommand]
	private void ClearAaguid() => SpoofAaguid = "";

	[RelayCommand(CanExecute = nameof(CanApplyAaguid))]
	private async Task ApplyAaguidAsync()
	{
		if (!IsSpoofAaguidValid) return;
		IsApplyingAaguid = true;
		try
		{
			bool hasSpoof = Authenticator.AuthenticatorIdentity.TryParseStoredAaguid(SpoofAaguid, out Guid g);
			Guid aaguidToApply = hasSpoof ? g : Authenticator.AuthenticatorIdentity.DefaultAaguid;
			string? normalized = hasSpoof ? g.ToString() : null;

			// Apply to Windows first; only persist the AAGUID once the update succeeds, so the store
			// never holds a value Windows did not register.
			int hr = await Task.Run(() =>
			{
				using var registrationLock = Authenticator.RegistrationLock.Acquire();
				int updateHr = Authenticator.PluginRegistration.UpdateDetails(aaguidToApply);
				if (updateHr >= Authenticator.Native.HResults.S_OK)
					AuthenticatorSettingsStore.Update(s => s.SpoofAaguid = normalized);
				return updateHr;
			});
			if (hr < Authenticator.Native.HResults.S_OK)
			{
				await DialogService.ShowErrorAsync(Strings.App_Settings_Aaguid_ApplyFailedTitle,
					Localizer.Format(Strings.App_Settings_Aaguid_ApplyFailedMessage, $"0x{hr:X8}"));
				return;
			}

			_storedSpoofAaguid = normalized;
			SpoofAaguid = normalized ?? "";
			SpoofAaguidStatus = normalized == null ? Strings.App_Settings_Aaguid_DefaultApplied : Strings.App_Settings_Aaguid_SpoofApplied;
			OnPropertyChanged(nameof(HasAaguidChanges));
			ApplyAaguidCommand.NotifyCanExecuteChanged();
		}
		finally
		{
			IsApplyingAaguid = false;
		}
	}

	private void LoadAaguidFromStore()
	{
		IsAaguidSpoofingAllowed = KeePassPasskeySettings.Current.AllowAaguidSpoofing;
		_storedSpoofAaguid = AuthenticatorSettingsStore.Load().SpoofAaguid;
		SpoofAaguid = NormalizeAaguid(_storedSpoofAaguid);
		SpoofAaguidStatus = "";
		OnPropertyChanged(nameof(HasAaguidChanges));
		OnPropertyChanged(nameof(CanApplyAaguid));
	}
	private Theme _theme = AppSettings.Current.Theme;
	public Theme Theme
	{
		get => _theme;
		set
		{
			if (!SetProperty(ref _theme, value)) return;
			AppSettings.Current.Theme = value;
			AppSettings.Save(AppSettings.Current);
			ApplyTheme(value);
		}
	}

	public IReadOnlyList<LanguageOption> Languages =>
		[new(null, Strings.App_Settings_Language_OptionSystem),
		 .. SupportedLanguages.All.Select(l => new LanguageOption(l.Tag, AppLanguage.NativeName(l.Tag), !l.Reviewed))];

	/// <summary>Follows the language in use, so it also covers "Use Windows language".</summary>
	public bool IsLanguageNotReviewed => !AppLanguage.IsCurrentReviewed;

	public LanguageOption SelectedLanguage
	{
		get => Languages.FirstOrDefault(o => o.Name == AppSettings.Current.Language) ?? Languages[0];
		set
		{
			if (value == null || value.Name == AppSettings.Current.Language) return;
			AppSettings.Current.Language = value.Name;
			AppSettings.Save(AppSettings.Current);
			OnPropertyChanged();
			// Posted: the switch rebuilds the page that holds the ComboBox raising this.
			Dispatcher.UIThread.Post(() => AppLanguage.Apply(value.Name));
		}
	}

	private bool _enableTrayIcon = AppSettings.Current.EnableTrayIcon;
	public bool EnableTrayIcon
	{
		get => _enableTrayIcon;
		set
		{
			if (!SetProperty(ref _enableTrayIcon, value)) return;
			AppSettings.Current.EnableTrayIcon = value;
			AppSettings.Save(AppSettings.Current);
			TrayStateChanged?.Invoke(this, EventArgs.Empty);
		}
	}

	internal static async Task SetTrayStartupTaskAsync(bool enable)
	{
		try
		{
			var task = await Windows.ApplicationModel.StartupTask.GetAsync(
				KeePassPasskeyProvider.Authenticator.PluginConstants.StartupTaskTrayApp);
			if (enable)
				await task.RequestEnableAsync();
			else
				task.Disable();
		}
		catch (Exception ex)
		{
			Log.Warn($"Couldn't update the tray startup task: {ex.Message}");
		}
	}

	internal event EventHandler? TrayStateChanged;

	internal void ReloadTrayIconState() =>
		SetProperty(ref _enableTrayIcon, AppSettings.Current.EnableTrayIcon, nameof(EnableTrayIcon));

	[ObservableProperty] public partial bool HasNonDefaultSettings { get; set; }
	[ObservableProperty] public partial bool CanResetToDefaults { get; set; }
	[ObservableProperty] public partial bool CanResetAlgorithms { get; set; }
	[ObservableProperty][NotifyPropertyChangedFor(nameof(CanSave))] public partial bool IsSaving { get; set; }
	[ObservableProperty][NotifyPropertyChangedFor(nameof(CanSave))] public partial bool HasUnsavedChanges { get; set; }
	public bool CanSave => HasUnsavedChanges && !IsSaving && !SettingsEnforced;

	private bool _isLoading;

	protected override void OnPropertyChanged(PropertyChangedEventArgs e)
	{
		base.OnPropertyChanged(e);
		if (!_isLoading && e.PropertyName is not (nameof(IsSaving) or nameof(HasUnsavedChanges) or nameof(EnableTrayIcon) or nameof(Theme) or nameof(SelectedLanguage)
				or nameof(SpoofAaguid) or nameof(IsApplyingAaguid) or nameof(SpoofAaguidStatus) or nameof(IsSaveToExistingEntryAvailable)
				or nameof(RegistrationWindowsHello) or nameof(RegistrationPrompt) or nameof(IsRegistrationSilent)
				or nameof(SignInWindowsHello) or nameof(SignInPrompt) or nameof(IsSignInSilent)))
			CheckForUnsavedChanges();
	}

	private void CheckForUnsavedChanges()
	{
		var current = BuildSettings();
		var defaults = WithConfigOnlySettings(new KeePassPasskeySettings());
		HasUnsavedChanges = !current.Equals(KeePassPasskeySettings.Current);
		HasNonDefaultSettings = !current.Equals(defaults);
		CanResetToDefaults = HasNonDefaultSettings && !KeePassPasskeySettings.Current.Equals(defaults) && !SettingsEnforced;
		CanResetAlgorithms = AlgorithmSelectionMode != defaults.AlgorithmSelectionMode
			|| AlgorithmPreferences.Any(p => !p.Enabled)
			|| !AlgorithmPreferences.Select(p => p.Algorithm).SequenceEqual(AlgorithmPreference.DefaultOrder);
	}

	// Settings without a control on this page pass through unchanged, so a save never resets them.
	private static KeePassPasskeySettings WithConfigOnlySettings(KeePassPasskeySettings settings)
	{
		settings.AllowAaguidSpoofing = KeePassPasskeySettings.Current.AllowAaguidSpoofing;
		settings.AlgorithmPreferences = AlgorithmPreference.KeepUnknown(settings.AlgorithmPreferences, KeePassPasskeySettings.Current.AlgorithmPreferences);
		return settings;
	}

	private KeePassPasskeySettings BuildSettings() => WithConfigOnlySettings(new()
	{
		RegistrationVerification = RegistrationVerification,
		SignInVerification = SignInVerification,
		SkipWindowsHelloAfterUnlock = SkipWindowsHelloAfterUnlock,
		UseLegacyNotificationPrompts = UseLegacyNotificationPrompts,
		ShowErrorNotifications = ShowErrorNotifications,
		AddPasskeyTag = AddPasskeyTag,
		SaveToExistingEntry = SaveToExistingEntry,
		EntryTitleTemplate = EntryTitleTemplate,
		ResolveTitlePlaceholders = ResolveTitlePlaceholders,
		NewEntryGroupMode = NewEntryGroupMode,
		ExcludeCredentialCheckMode = ExcludeCredentialCheckMode,
		AlgorithmSelectionMode = AlgorithmSelectionMode,
		AlgorithmPreferences = AlgorithmPreferences.Select(p => new AlgorithmPreference(p.Algorithm, p.Enabled)).ToList(),
		NotificationVerificationTimeoutMilliseconds = (int)NotificationTimeoutSeconds * 1000,
		LogLevel = LogLevel,
		IsCredentialSyncEnabled = SyncCredentialsToWindows,
		CheckForPluginUpdates = CheckForPluginUpdates,
		StatusRefreshIntervalMilliseconds = (int)StatusRefreshIntervalSeconds * 1000,
		NewPasskeyBackupEligible = NewPasskeyBackupEligible,
		NewPasskeyBackupState = NewPasskeyBackupState && NewPasskeyBackupEligible, // BS implies BE
		CreatePrfSecret = CreatePrfSecret,
	});

	public static PasskeyEntryGroupMode[] GroupModes { get; } = Enum.GetValues<PasskeyEntryGroupMode>();
	public static ExcludeCredentialCheckMode[] ExcludeCredentialCheckModes { get; } = Enum.GetValues<ExcludeCredentialCheckMode>();
	public static AlgorithmSelectionMode[] AlgorithmSelectionModes { get; } = Enum.GetValues<AlgorithmSelectionMode>();
	public static LogLevel[] LogLevels { get; } = Enum.GetValues<LogLevel>();
	public static Theme[] Themes { get; } = Enum.GetValues<Theme>();
	public string AppVersion => DiagnosticsViewModel.ClientVersionShort;
	public string AppVersionFull => DiagnosticsViewModel.ClientVersionWithChannel;

	public string VerifyReleaseMessage =>
		_verifyReleaseIndex < 0 ? ChannelIcon.Description : VerifyRelease(Principles[_verifyReleaseIndex]);
	private static readonly string[] Principles = ["Its'y ywzxy. Ajwnkd.", "Xjqk-hzxytid.", "Dtzw ufxxpjdx. Dtzw fhhtzsyx.", "Sty dtzw ufxxpjdx, sty dtzw fhhtzsyx.", "Xtajwjnls. Fqbfdx. Dtzwx."];
	private int _verifyReleaseIndex = -1;

	[RelayCommand]
	private void VerifyRelease()
	{
		_verifyReleaseIndex = (_verifyReleaseIndex + 1) % Principles.Length;
		OnPropertyChanged(nameof(VerifyReleaseMessage));
	}

	private static string VerifyRelease(string text)
	{
		char[] result = new char[text.Length];
		for (int i = 0; i < text.Length; i++)
		{
			char c = text[i];
			if (char.IsLetter(c))
			{
				char base_ = char.IsUpper(c) ? 'A' : 'a';
				result[i] = (char)((c - base_ + 21) % 26 + base_);
			}
			else
			{
				result[i] = c;
			}
		}
		return new string(result);
	}

	private static readonly string LicensePath =
		Path.Combine(AppContext.BaseDirectory, "Resources", "LICENSE.txt");
	private static readonly string ThirdPartyNoticesPath =
		Path.Combine(AppContext.BaseDirectory, "Resources", "THIRD_PARTY_NOTICES.txt");

	public bool HasLicense { get; } = File.Exists(LicensePath);
	public bool HasThirdPartyNotices { get; } = File.Exists(ThirdPartyNoticesPath);

	[RelayCommand]
	private void OpenUrl(string url) =>
		System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
		{
			FileName = url,
			UseShellExecute = true,
		});

	[RelayCommand]
	private void OpenLicense() =>
		System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
		{
			FileName = LicensePath,
			UseShellExecute = true,
		});

	[RelayCommand]
	private void OpenThirdPartyNotices() =>
		System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
		{
			FileName = ThirdPartyNoticesPath,
			UseShellExecute = true,
		});

	[RelayCommand]
	private async Task CopyToClipboard(string? text)
	{
		if (text is null) return;
		await Application.CopyToClipboardAsync(text);
	}

	// Log level takes effect immediately without a full KeePass save.
	// Current is cloned rather than mutated so Current.LogLevel stays at the last
	// KeePass-synced value, keeping the Save button enabled and allowing Reset to revert.
	// Until saved or reset, Log.MinLevel intentionally differs from Current.LogLevel.
	partial void OnLogLevelChanged(LogLevel value)
	{
		if (_isLoading) return;
		var toCache = KeePassPasskeySettings.Current.Clone();
		toCache.LogLevel = value;
		SettingsCache.Save(toCache);
	}

	internal static void ApplyTheme(Theme theme) =>
		Application.Current!.RequestedThemeVariant = theme switch
		{
			Theme.Light => ThemeVariant.Light,
			Theme.Dark => ThemeVariant.Dark,
			_ => ThemeVariant.Default,
		};

	[RelayCommand]
	private void Reset()
	{
		LoadFromCurrent();
		SettingsCache.Save(KeePassPasskeySettings.Current);
	}

	[RelayCommand]
	private void ResetToDefaults() => LoadFrom(new KeePassPasskeySettings());

	// Background reload (cache file changed): never clobber unsaved edits.
	internal void ReloadFromCurrent()
	{
		if (HasUnsavedChanges)
			CheckForUnsavedChanges();
		else
			LoadFromCurrent();
	}

	[ObservableProperty] public partial bool IsLoading { get; set; }
	// Set when the on-entry pull from KeePass fails; the page shows a hint.
	[ObservableProperty] public partial bool LoadFailed { get; set; }
	// KeePass.config.enforced.xml sets the settings, so a save is stored but does not take effect.
	[ObservableProperty][NotifyPropertyChangedFor(nameof(CanSave))] public partial bool SettingsEnforced { get; set; }

	// Entering the page: block the UI and reload, overriding any stale in-progress edits.
	internal async Task LoadOnEnterAsync()
	{
		IsLoading = true;
		try { LoadFailed = !await SyncFromKeePassAsync(force: true); }
		finally { IsLoading = false; }
	}

	// Background sync (plugin reconnect): refresh but keep unsaved edits.
	internal Task SyncFromKeePassAsync() => SyncFromKeePassAsync(force: false);

	private async Task<bool> SyncFromKeePassAsync(bool force)
	{
		if (!force && HasUnsavedChanges) return false;

		var response = await Task.Run(() =>
			new PipeClient(msg => Log.Debug(msg, nameof(PipeClient))).GetSettings());

		if (response == null || response.ErrorCode != null) return false;

		SettingsEnforced = response.SettingsEnforced;
		if (!response.Settings.Equals(KeePassPasskeySettings.Current))
		{
			KeePassPasskeySettings.Current = response.Settings;
			SettingsCache.Save(response.Settings);
		}
		await Task.Run(Authenticator.AuthenticatorIdentity.RestoreDefaultIfSpoofingDisallowed);

		// Re-check: the user may have started editing while the pipe call ran.
		if (force || !HasUnsavedChanges)
			LoadFromCurrent();
		LoadFailed = false;
		return true;
	}

	public SettingsViewModel() => LoadFromCurrent();

	private void LoadFromCurrent()
	{
		LoadFrom(KeePassPasskeySettings.Current);
		LoadAaguidFromStore();
	}

	private void LoadFrom(KeePassPasskeySettings c)
	{
		_isLoading = true;
		RegistrationVerification = c.RegistrationVerification;
		SignInVerification = c.SignInVerification;
		SkipWindowsHelloAfterUnlock = c.SkipWindowsHelloAfterUnlock;
		UseLegacyNotificationPrompts = c.UseLegacyNotificationPrompts;
		ShowErrorNotifications = c.ShowErrorNotifications;
		AddPasskeyTag = c.AddPasskeyTag;
		SaveToExistingEntry = c.SaveToExistingEntry;
		EntryTitleTemplate = c.EntryTitleTemplate;
		ResolveTitlePlaceholders = c.ResolveTitlePlaceholders;
		NewEntryGroupMode = c.NewEntryGroupMode;
		ExcludeCredentialCheckMode = c.ExcludeCredentialCheckMode;
		AlgorithmSelectionMode = c.AlgorithmSelectionMode;
		LoadAlgorithmPreferences(c.AlgorithmPreferences);
		NotificationTimeoutSeconds = c.NotificationVerificationTimeoutMilliseconds / 1000;
		LogLevel = c.LogLevel;
		SyncCredentialsToWindows = c.IsCredentialSyncEnabled;
		CheckForPluginUpdates = c.CheckForPluginUpdates;
		StatusRefreshIntervalSeconds = c.StatusRefreshIntervalMilliseconds / 1000;
		NewPasskeyBackupEligible = c.NewPasskeyBackupEligible;
		NewPasskeyBackupState = c.NewPasskeyBackupState && c.NewPasskeyBackupEligible;
		CreatePrfSecret = c.CreatePrfSecret;
		_isLoading = false;
		CheckForUnsavedChanges();
	}

	[RelayCommand]
	private async Task SaveAsync()
	{
		IsSaving = true;
		try
		{
			var settings = BuildSettings();

			var response = await Task.Run(() =>
				new PipeClient(msg => Log.Debug(msg, nameof(PipeClient)))
					.SaveSettings(new SaveSettingsRequest { Settings = settings }));

			if (response == null || response.ErrorCode != null)
			{
				string detail = response?.ErrorMessage ?? Strings.App_Settings_SaveFailedNotRunning;
				await DialogService.ShowErrorAsync(Strings.App_Settings_SaveFailedTitle, detail);
				return;
			}

			// Enforced: the plugin stored the save but still applies the enforced values, so take
			// those back rather than caching values the provider must not act on.
			if (SettingsEnforced)
				await SyncFromKeePassAsync(force: true);
			else
			{
				KeePassPasskeySettings.Current = settings;
				SettingsCache.Save(settings);
				HasUnsavedChanges = false;
			}

			// Reflect the change in the Windows cache immediately. The app is the packaged
			// process, so it can call the WebAuthn cache APIs directly.
			await Task.Run(() => Authenticator.CredentialCache.Refresh(
				Authenticator.PluginConstants.KeePassPasskeyProviderClsid));
		}
		finally
		{
			IsSaving = false;
		}
	}
}
