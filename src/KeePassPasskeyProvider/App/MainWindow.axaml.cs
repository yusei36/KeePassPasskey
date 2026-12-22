// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Platform;
using Avalonia.Threading;
using FluentAvalonia.UI.Controls;
using FluentAvalonia.UI.Windowing;
using KeePassPasskeyProvider.App.Pages;
using KeePassPasskeyProvider.App.Utils;
using KeePassPasskeyProvider.App.ViewModel;
using KeePassPasskeyProvider.Util;

namespace KeePassPasskeyProvider.App;

public partial class MainWindow : FAAppWindow
{
	private DiagnosticsPage? _diagnosticsPage;
	private SettingsPage? _settingsPage;
	private FANavigationViewItem? _currentItem;
	private bool _suppressSelectionChanged;

	public MainWindow() : this(new MainWindowViewModel()) { } // required by Avalonia XAML loader

	public MainWindow(MainWindowViewModel viewModel)
	{
		InitializeComponent();
		// FAAppWindow.Icon (the title bar image) replaces the window icon with one bitmap; give Windows the multi-size .ico back.
		using (var ico = AssetLoader.Open(new Uri("avares://KeePassPasskeyProvider/Resources/app-icon.ico")))
			((Window)this).Icon = new WindowIcon(ico);
		// FAAppWindow can leave the title bar background unset (seen in light mode), and an unset background isn't hit-testable, so only the icon and title would drag.
		TitleBar.BackgroundColor = Colors.Transparent;
		TitleBar.InactiveBackgroundColor = Colors.Transparent;
		DataContext = viewModel;
		viewModel.PropertyChanged += OnViewModelPropertyChanged;
		NavView.SelectionChanged += NavView_SelectionChanged;
		NavView.TemplateApplied += (_, e) =>
		{
			if (e.NameScope.Find<Grid>("ItemsContainerGrid") is { } grid)
				grid.Margin = new Avalonia.Thickness(0);
		};

		WindowChrome.RemoveBorder(this);
		WindowChrome.SetCloaked(this, true);

		AppLanguage.Changed += OnLanguageChanged;
		Closed += (_, _) => AppLanguage.Changed -= OnLanguageChanged;
	}

	// Views read their text once (x:Static), so they are rebuilt; the view models keep unsaved settings.
	private void OnLanguageChanged(object? sender, EventArgs e)
	{
		DevBuildInfoBar.Title = Strings.App_InfoBar_DevBuildTitle;
		DevBuildInfoBar.Message = Strings.App_InfoBar_DevBuildMessage;
		NotPackagedInfoBar.Title = Strings.App_InfoBar_NotPackagedTitle;
		NotPackagedInfoBar.Message = Strings.App_InfoBar_NotPackagedMessage;
		foreach (var item in NavView.MenuItems.Concat(NavView.FooterMenuItems).OfType<FANavigationViewItem>())
		{
			item.Content = item.Tag?.ToString() switch
			{
				"home" => Strings.App_Nav_Status,
				"diagnostics" => Strings.App_Nav_Diagnostics,
				"settings" => Strings.App_Nav_Settings,
				_ => item.Content,
			};
		}

		_diagnosticsPage = null;
		_settingsPage = null;
		if (_currentItem != null && DataContext is MainWindowViewModel vm)
			Navigate(_currentItem, vm, reloadSettings: false);
	}

	protected override void OnApplyTemplate(TemplateAppliedEventArgs e)
	{
		base.OnApplyTemplate(e);
		if (e.NameScope.Find<Image>("Icon") is { } icon)
		{
			icon.Width = 22;
			icon.Height = 22;
			icon.Margin = new Avalonia.Thickness(12, 0, 0, 0);
		}
		if (e.NameScope.Find<TextBlock>("TitleText") is { } title)
		{
			title.Margin = new Avalonia.Thickness(38, 0, 0, 0);
		}
	}

	protected override void OnOpened(EventArgs e)
	{
		base.OnOpened(e);
		WindowChrome.RemoveBorder(this); // again, in case the handle did not exist yet in the constructor
		DispatcherTimer.RunOnce(() => WindowChrome.SetCloaked(this, false), WindowChrome.UncloakDelay);
	}

	protected override void OnLoaded(RoutedEventArgs e)
	{
		base.OnLoaded(e);
		if (Program.StartOnSettings)
			NavigateToSettings();
		else
			NavigateToHome();
	}

	internal void NavigateToHome()
	{
		NavView.SelectedItem = NavView.MenuItems.OfType<FANavigationViewItem>().First();
	}

	internal void NavigateToSettings()
	{
		var settings = NavView.FooterMenuItems.OfType<FANavigationViewItem>()
			.FirstOrDefault(i => i.Tag?.ToString() == "settings");
		if (settings != null)
			NavView.SelectedItem = settings;
	}

	/// <summary>Brings the window back from the tray or from behind other windows, on the given page.
	/// Reached from the tray menu and from a second launch of the app.</summary>
	internal void ShowOnPage(bool settings)
	{
		Show();
		WindowState = WindowState.Normal;
		Activate();
		if (settings)
			NavigateToSettings();
		else
			NavigateToHome();
	}

	protected override void OnClosing(WindowClosingEventArgs e)
	{
		base.OnClosing(e);

		if (AppSettings.Current.EnableTrayIcon && e.CloseReason == WindowCloseReason.WindowClosing)
		{
			e.Cancel = true;
			Hide();
		}
	}

	private void NavView_SelectionChanged(object? sender, FANavigationViewSelectionChangedEventArgs args)
	{
		if (_suppressSelectionChanged) return;
		if (args.SelectedItem is not FANavigationViewItem item) return;
		var vm = (MainWindowViewModel)DataContext!;

		if (_currentItem is { } current && current != item
			&& current.Tag?.ToString() == "settings" && vm.Settings.HasUnsavedChanges)
		{
			Dispatcher.UIThread.Post(() => _ = ConfirmLeaveSettingsAsync(current, item, vm));
			return;
		}

		_currentItem = item;
		Navigate(item, vm);
	}

	// SelectionChanged cannot be cancelled, so the highlight is reverted while asking.
	private async Task ConfirmLeaveSettingsAsync(
		FANavigationViewItem settingsItem, FANavigationViewItem target, MainWindowViewModel vm)
	{
		SelectWithoutNavigating(settingsItem);
		switch (await DialogService.ShowUnsavedChangesAsync())
		{
			case UnsavedChangesChoice.Cancel:
				return;
			case UnsavedChangesChoice.Save:
				await vm.Settings.SaveCommand.ExecuteAsync(null);
				if (vm.Settings.HasUnsavedChanges) return; // save failed and reported itself
				break;
			case UnsavedChangesChoice.Discard:
				vm.Settings.ResetCommand.Execute(null);
				break;
		}
		SelectWithoutNavigating(target);
		_currentItem = target;
		Navigate(target, vm);
	}

	private void Navigate(FANavigationViewItem item, MainWindowViewModel vm, bool reloadSettings = true)
	{
		vm.Diagnostics.LogPanel.IsLogVisible = false;
		switch (item.Tag?.ToString())
		{
			case "home":
				NavView.Content = new HomePage { DataContext = vm };
				break;
			case "diagnostics":
				vm.Diagnostics.LogPanel.IsLogVisible = true;
				_diagnosticsPage ??= new DiagnosticsPage { DataContext = vm.Diagnostics };
				NavView.Content = _diagnosticsPage;
				break;
			case "settings":
				_settingsPage ??= new SettingsPage(vm.Settings);
				if (reloadSettings)
					_ = vm.Settings.LoadOnEnterAsync();
				NavView.Content = _settingsPage;
				break;
		}
	}

	private void SelectWithoutNavigating(FANavigationViewItem item)
	{
		_suppressSelectionChanged = true;
		NavView.SelectedItem = item;
		_suppressSelectionChanged = false;
	}

	private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
	{
		if (e.PropertyName == nameof(MainWindowViewModel.IsRefreshing) && sender is MainWindowViewModel vm)
			Cursor = vm.IsRefreshing ? new Cursor(StandardCursorType.Wait) : Cursor.Default;
	}
}
