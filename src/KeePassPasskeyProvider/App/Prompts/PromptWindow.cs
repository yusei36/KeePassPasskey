// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;
using KeePassPasskeyProvider.App.Utils;
using KeePassPasskeyProvider.App.ViewModel;

namespace KeePassPasskeyProvider.App.Prompts;

/// <summary>
/// Base for the ceremony prompts. Closing without confirming always means cancelled, which covers
/// the close button, Escape and the countdown alike.
/// </summary>
public abstract class PromptWindow : Window
{
	private static readonly TimeSpan MaxPending = TimeSpan.FromSeconds(30);

	private PromptViewModelBase? _viewModel;
	private bool _closeAfterPending;
	private bool _closed;

	protected PromptWindow() => WindowChrome.SetCloaked(this, true);

	/// <summary>The prewarm window has to composite, so it opts out.</summary>
	internal void Uncloak() => WindowChrome.SetCloaked(this, false);

	protected void Attach(PromptViewModelBase viewModel)
	{
		_viewModel = viewModel;
		DataContext = viewModel;
		viewModel.CloseRequested += OnCloseRequested;
		viewModel.Confirmed += OnConfirmed;
	}

	internal void CloseAfterPending()
	{
		_closeAfterPending = true;
		if (!_closed) Close();
	}

	// While pending, the user can no longer cancel: KeePass would still save the passkey.
	protected override void OnClosing(WindowClosingEventArgs e)
	{
		if (_viewModel is { IsPending: true } && !_closeAfterPending) e.Cancel = true;
		base.OnClosing(e);
	}

	protected override void OnOpened(EventArgs e)
	{
		base.OnOpened(e);
		_viewModel?.StartCountdown();
		DispatcherTimer.RunOnce(Uncloak, WindowChrome.UncloakDelay);
	}

	protected override void OnKeyDown(KeyEventArgs e)
	{
		if (e.Key == Key.Escape)
		{
			e.Handled = true;
			Close();
			return;
		}

		if (e.Key == Key.Enter && _viewModel is { CanConfirm: true } vm)
		{
			e.Handled = true;
			vm.ConfirmCommand.Execute(null);
			return;
		}

		base.OnKeyDown(e);
	}

	protected override void OnClosed(EventArgs e)
	{
		_closed = true;
		if (_viewModel is { } vm)
		{
			vm.CloseRequested -= OnCloseRequested;
			vm.Confirmed -= OnConfirmed;
			vm.Dispose();
		}
		base.OnClosed(e);
	}

	private void OnCloseRequested(object? sender, EventArgs e) => Close();

	private void OnConfirmed(object? sender, EventArgs e) => DispatcherTimer.RunOnce(CloseAfterPending, MaxPending);
}
