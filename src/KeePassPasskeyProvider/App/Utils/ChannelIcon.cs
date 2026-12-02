// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Media;
using KeePassPasskeyProvider.Authenticator;

namespace KeePassPasskeyProvider.App.Utils;

/// <summary>Distribution-channel icon and info text shown in the About and Diagnostics views.</summary>
public static class ChannelIcon
{
	public static Geometry Geometry => PluginConstants.Channel switch
	{
		DistributionChannel.Store => FluentIcons.StoreMicrosoft,
		DistributionChannel.Dev => FluentIcons.WindowDevEdit,
		_ => FluentIcons.DrawerArrowDownload,
	};

	public static string Description => PluginConstants.Channel switch
	{
		DistributionChannel.Store => Strings.App_Channel_Store,
		DistributionChannel.Dev => Strings.App_Channel_Dev,
		_ => Strings.App_Channel_GitHub,
	};
}
