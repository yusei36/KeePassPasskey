// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
#if DEBUG
using KeePassPasskeyProvider.App.ViewModel;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Passkey;

namespace KeePassPasskeyProvider.App.Prompts;

/// <summary>Debug-only harness (<c>/promptdemo [language] [light|dark]</c>): both prompts with sample data.</summary>
internal static class PromptDemo
{
	internal static int Run(string? language, string? theme)
	{
		if (language != null) Localization.AppLanguage.Apply(language);
		Avalonia.Styling.ThemeVariant? variant = theme?.ToLowerInvariant() switch
		{
			"light" => Avalonia.Styling.ThemeVariant.Light,
			"dark" => Avalonia.Styling.ThemeVariant.Dark,
			_ => null,
		};

		// Stands in for the browser window a real ceremony hands us.
		nint owner = Util.Win32Native.GetForegroundWindow();
		Log.Info($"Demo owner window 0x{owner:X}", nameof(PromptDemo));

		// Mirrors ComServer, so the demo warms up the way a ceremony does.
		PromptHost.WarmUp();

		var databases = new List<DatabaseInfo>
		{
			new() { Id = "db1", Name = "Personal.kdbx" },
			new() { Id = "db2", Name = "Work.kdbx" },
			new() { Id = "db3", Name = "Archive.kdbx" },
		};

		var candidates = new List<EntryMatchInfo>
		{
			Entry("e1", "db1", "Personal.kdbx", "Personal Email", hasPasskey: false, selected: true),
			Entry("e2", "db2", "Work.kdbx", "Work Portal", hasPasskey: false, selected: false),
			Entry("e3", "db1", "Personal.kdbx", "example.com Shop", hasPasskey: true, selected: false),
			Entry("e4", "db1", "Personal.kdbx", "Forum Account", hasPasskey: false, selected: false),
			Entry("e5", "db3", "Archive.kdbx", "Backup Login", hasPasskey: true, selected: false),
			Entry("e6", "db1", "Personal.kdbx", "Old Account With A Very Long Title That Should Be Trimmed", hasPasskey: false, selected: false),
			Entry("e7", "db2", "Work.kdbx", "Shared Team Login", hasPasskey: true, selected: false),
			Entry("e8", "db3", "Archive.kdbx", "Retired Account", hasPasskey: false, selected: false),
		};

		PromptWindow? shown = null;
		var choice = PromptHost.Show<(bool Approved, string Target)>(
			tcs =>
			{
				if (variant != null) Avalonia.Application.Current!.RequestedThemeVariant = variant;
				var viewModel = new RegistrationPromptViewModel(new Authenticator.UserVerification.RegistrationVerification(
					owner, Guid.NewGuid(), "example.com", "jordan@example.com",
					databases, candidates, EnterpriseAttestationRequested: true, PasskeyAlgorithm.MLDSA65)) { StaysOpenOnConfirm = true };
				var window = new RegistrationPromptWindow(viewModel);
				shown = window;
				(bool, string) Result() => (
					viewModel.Approved,
					viewModel.TargetEntry?.EntryUuid ?? viewModel.TargetDatabase?.Name ?? "(none)");
				viewModel.Confirmed += (_, _) => tcs.TrySetResult(Result());
				window.Closed += (_, _) => tcs.TrySetResult(Result());
				return window;
			},
			owner, (false, "(canceled)"), CancellationToken.None);

		Log.Info($"Passkey creation prompt: approved={choice.Approved} target={choice.Target}", nameof(PromptDemo));
		if (choice.Approved) SimulateKeePass(shown!, PendingDemoDuration);

		bool signedIn = PromptHost.Show(
			tcs =>
			{
				if (variant != null) Avalonia.Application.Current!.RequestedThemeVariant = variant;
				var viewModel = new SignInPromptViewModel(new Authenticator.UserVerification.SignInVerification(
					owner, Guid.NewGuid(), "example.com", "jordan@example.com",
					EntryTitle: "Personal Email", DatabaseName: "Personal.kdbx")) { StaysOpenOnConfirm = true };
				var window = new SignInPromptWindow(viewModel);
				shown = window;
				viewModel.Confirmed += (_, _) => tcs.TrySetResult(true);
				window.Closed += (_, _) => tcs.TrySetResult(viewModel.Approved);
				return window;
			},
			owner, false, CancellationToken.None);

		Log.Info($"Sign-in prompt: approved={signedIn}", nameof(PromptDemo));
		if (signedIn) SimulateKeePass(shown!, PendingDemoDuration);
		return 0;
	}

	private static readonly TimeSpan PendingDemoDuration = TimeSpan.FromSeconds(3);

	private static void SimulateKeePass(PromptWindow window, TimeSpan duration)
	{
		using var pending = new PendingPrompt();
		pending.Attach(window, CancellationToken.None);
		Thread.Sleep(duration);
	}

	private static EntryMatchInfo Entry(string uuid, string dbId, string dbName, string title, bool hasPasskey, bool selected)
		=> new()
		{
			EntryUuid = uuid,
			DatabaseId = dbId,
			DatabaseName = dbName,
			Title = title,
			UserName = "",
			HasPasskey = hasPasskey,
			IsSelected = selected,
		};
}
#endif
