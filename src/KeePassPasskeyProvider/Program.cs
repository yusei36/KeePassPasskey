// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;
using Windows.ApplicationModel;
using Windows.ApplicationModel.Activation;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Settings;
using KeePassPasskeyProvider.Authenticator;
using KeePassPasskeyProvider.Authenticator.Native;
using KeePassPasskeyProvider.App;
using KeePassPasskeyProvider.Localization;
using KeePassPasskeyProvider.Util;

namespace KeePassPasskeyProvider;

/// <summary>
/// Entry point for the managed passkey COM server.
/// Handles both -ActivateAuthenticator (COM server mode)
/// and /register | /unregister | /status (management mode).
/// </summary>
internal static class Program
{
	/// <summary>Set before starting the Avalonia app; tells the main window to hide itself on first open.</summary>
	internal static bool StartHidden { get; private set; }

	/// <summary>Set before starting the Avalonia app; opens on Settings rather than Home.</summary>
	internal static bool StartOnSettings { get; private set; }

	[MTAThread]
	private static int Main(string[] args)
	{
		KeePassPasskeySettings.Current = SettingsCache.TryLoad() ?? new KeePassPasskeySettings();
		AppSettings.Current = AppSettings.TryLoad() ?? new AppSettings();
		AppLanguage.Apply(AppSettings.Current.Language);

		Log.Configure(
			Path.Combine(AppPaths.LogDir, PluginConstants.ProviderLogFileName),
			KeePassPasskeySettings.Current.LogLevel);

		Log.Info($"Provider {PipeConstants.Version} ({PluginConstants.Channel} channel), PID {Environment.ProcessId}");

		if (IsToastActivation())
			return 0;

		if (IsStartupActivation(out string taskId))
		{
			if (taskId == PluginConstants.StartupTaskTrayApp)
			{
				if (!AppSettings.Current.EnableTrayIcon)
				{
					Log.Info("Startup task: tray icon disabled, exiting");
					return 0;
				}
				Log.Info("Startup task: launching as tray icon");
				return RunManagementUI(startHidden: true);
			}
			return 0;
		}

		bool activateAuthenticator = args.Any(a =>
			string.Equals(a, "-ActivateAuthenticator", StringComparison.OrdinalIgnoreCase));

		if (activateAuthenticator)
		{
			Log.Info($"-ActivateAuthenticator received (log level: {Log.MinLevel})");
			return ComServer.RunComServer();
		}

#if DEBUG
		if (args.Any(a => string.Equals(a, "/promptdemo", StringComparison.OrdinalIgnoreCase)))
		{
			var demoArgs = args.SkipWhile(a => !string.Equals(a, "/promptdemo", StringComparison.OrdinalIgnoreCase)).Skip(1).ToArray();
			return App.Prompts.PromptDemo.Run(demoArgs.ElementAtOrDefault(0), demoArgs.ElementAtOrDefault(1));
		}
#endif

		bool syncCredential = args.Any(a =>
			string.Equals(a, "/synccredential", StringComparison.OrdinalIgnoreCase));

		if (syncCredential)
			return RunSyncCredential();

		// Opened from KeePass's Tools menu.
		if (args.Any(a => string.Equals(a, "/settings", StringComparison.OrdinalIgnoreCase)))
			return RunManagementUI(startOnSettings: true);

		// No args: show management UI
		if (args.Length == 0)
			return RunManagementUI();

		// /register | /unregister | /status - attach to parent console so output is visible
		_ = Win32Native.AttachConsole(Win32Native.ATTACH_PARENT_PROCESS);

		return RunManagementCommand(args);
	}

	/// <summary>
	/// One-shot credential-cache sync, invoked by the KeePass plugin on database events.
	/// Reconciles the Windows credential cache with the open databases and exits; no COM server,
	/// no message loop. When sync is disabled, clears the cache instead.
	/// </summary>
	private static int RunSyncCredential()
	{
		Log.Info($"/synccredential received (log level: {Log.MinLevel})");

		RefreshSettingsFromKeePass();

		// The cache APIs require the authenticator to be known to the platform. This is cheap when it
		// is registered with the current details; after an update that changed them (e.g. new
		// algorithms) it pushes them once, since KeePass starts this sync on every launch.
		PluginRegistration.EnsureRegisteredAndCurrent();
		AuthenticatorIdentity.RestoreDefaultIfSpoofingDisallowed();
		CredentialCache.Refresh(PluginConstants.KeePassPasskeyProviderClsid);
		return 0;
	}

	private static void RefreshSettingsFromKeePass()
	{
		var response = new PipeClient(msg => Log.Debug(msg, nameof(PipeClient))).GetSettings();
		if (response == null || response.ErrorCode != null)
		{
			Log.Warn($"Couldn't refresh settings from KeePass, keeping the cached ones: {response?.ErrorMessage ?? "no response"}");
			return;
		}
		if (response.Settings.Equals(KeePassPasskeySettings.Current)) return;

		KeePassPasskeySettings.Current = response.Settings;
		SettingsCache.Save(response.Settings);
		Log.Info("Settings refreshed from KeePass");
	}

	private static bool IsToastActivation()
	{
		try
		{
			return AppInstance.GetActivatedEventArgs()?.Kind == ActivationKind.ToastNotification;
		}
		catch
		{
			return false;
		}
	}

	private static bool IsStartupActivation(out string taskId)
	{
		taskId = string.Empty;
		try
		{
			var activation = AppInstance.GetActivatedEventArgs();
			if (activation?.Kind == ActivationKind.StartupTask)
			{
				taskId = ((Windows.ApplicationModel.Activation.StartupTaskActivatedEventArgs)activation).TaskId;
				return true;
			}
		}
		catch { }
		return false;
	}

	/// <summary>
	/// Management UI mode (no args). Shows an Avalonia window on a dedicated STA thread.
	/// Uses a mutex to ensure only one UI instance runs.
	/// </summary>
	private static int RunManagementUI(bool startHidden = false, bool startOnSettings = false)
	{
		StartHidden = startHidden;
		StartOnSettings = startOnSettings;
		var mutex = new Mutex(false, PluginConstants.ManagementUiMutexName);

		try
		{
			if (!mutex.WaitOne(0))
			{
				// Another instance is running; activate its window if this is a normal launch
				Log.Info("Another instance is already running; activating the existing window");
				if (!startHidden)
					ActivateExistingWindow(startOnSettings);
				return 0;
			}

			// Mutex acquired; we are the first instance
			Log.Info($"First instance; starting UI (log level: {Log.MinLevel})");
			int exitCode = 0;
			var uiThread = new Thread(() =>
			{
				exitCode = BuildAvaloniaApp()
					.StartWithClassicDesktopLifetime([]);
			});
			uiThread.SetApartmentState(ApartmentState.STA);
			uiThread.Start();
			uiThread.Join();
			return exitCode;
		}
		finally
		{
			mutex?.Dispose();
		}
	}

	private static void ActivateExistingWindow(bool onSettings = false)
	{
		var existing = System.Diagnostics.Process.GetProcessesByName("KeePassPasskeyProvider")
			.FirstOrDefault(p => p.Id != Environment.ProcessId);

		if (existing == null)
		{
			Log.Warn("Couldn't find the existing process");
			return;
		}

		// We may take the foreground because the process that started us held it; pass that on, so
		// the running instance can raise its own window when it is the one acting.
		Win32Native.AllowSetForegroundWindow(existing.Id);

		// A window that is already open can only change page by being asked to, so this route always
		// goes through the event; its handler shows and raises the window as well.
		if (onSettings && SignalRunningInstance(PluginConstants.ShowSettingsEventName))
			return;

		nint hwnd = existing.MainWindowHandle;
		if (hwnd != 0)
		{
			Win32Native.ShowWindow(hwnd, Win32Native.SW_RESTORE);
			Win32Native.SetForegroundWindow(hwnd);
			Log.Info($"Activated window 0x{hwnd:X}");
			return;
		}

		// Window is hidden to tray — signal the running instance to show itself
		if (!SignalRunningInstance(PluginConstants.ShowEventName))
			Log.Warn("Couldn't find the existing window or show-window event");
	}

	private static bool SignalRunningInstance(string eventName)
	{
		nint ev = Win32Native.OpenEvent(Win32Native.EVENT_MODIFY_STATE, false, eventName);
		if (ev == 0) return false;

		Win32Native.SetEvent(ev);
		Win32Native.CloseHandle(ev);
		Log.Info("Signaled the running instance: " + eventName);
		return true;
	}

	private static AppBuilder BuildAvaloniaApp()
		=> AppBuilder.Configure<Application>()
			.UsePlatformDetect()
			.With(AppFontFallbacks.Options)
			.LogToTrace();

	/// <summary>
	/// Management command mode (/register, /unregister, /status).
	/// Handles COM registration, unregistration, and status queries.
	/// </summary>
	private static int RunManagementCommand(string[] args)
	{
		string cmd = args.Length > 1 ? args[1] : (args.Length > 0 ? args[0] : string.Empty);

		switch (cmd.ToLowerInvariant())
		{
			case "/register":
			{
				int hr = PluginRegistration.Register();
				if (hr >= HResults.S_OK)
					Console.WriteLine("KeePassPasskey Provider registered successfully.");
				else
					Console.WriteLine($"Registration failed: 0x{hr:X8}");
				return hr >= HResults.S_OK ? 0 : 1;
			}

			case "/unregister":
			{
				int hr = PluginRegistration.Unregister();
				if (hr >= HResults.S_OK)
					Console.WriteLine("KeePassPasskey Provider unregistered.");
				else
					Console.WriteLine($"Unregister failed: 0x{hr:X8}");
				return hr >= HResults.S_OK ? 0 : 1;
			}

			case "/status":
			{
				int hr = PluginRegistration.GetState(out var state);
				if (hr >= HResults.S_OK)
				{
					string stateStr = state == AuthenticatorState.AuthenticatorState_Enabled
						? "Enabled" : "Disabled";
					Console.WriteLine($"Plugin state: {stateStr}");
				}
				else
				{
					Console.WriteLine($"GetPluginState failed: 0x{hr:X8}");
				}
				return hr >= HResults.S_OK ? 0 : 1;
			}

			case "/dumpcredentials":
			{
				CredentialCache.DumpCredentials(
					PluginConstants.KeePassPasskeyProviderClsid, Console.WriteLine);
				return 0;
			}

			case "/clearcredentials":
			{
				bool cleared = CredentialCache.ClearWindowsCache(PluginConstants.KeePassPasskeyProviderClsid);
				Console.WriteLine(cleared
					? "Windows credential cache cleared. It repopulates on the next database open or save."
					: "Could not clear the Windows credential cache; see the provider log.");
				return cleared ? 0 : 1;
			}

			default:
				Console.WriteLine("KeePassPasskey Provider");
				Console.WriteLine("Usage: KeePassPasskeyProvider.exe /register | /unregister | /status | /dumpcredentials | /clearcredentials");
				return 0;
		}
	}
}
