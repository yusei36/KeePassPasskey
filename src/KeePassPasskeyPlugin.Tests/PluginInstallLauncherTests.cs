// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassPasskeyShared.Update;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class PluginInstallLauncherTests
{
	[Theory]
	[InlineData(@"C:\Program Files\KeePass Password Safe 2\Plugins")]
	[InlineData(@"D:\PortableApps\KeePass\Plugins")]
	[InlineData(@"C:\Users\me\KeePass (x64)\Plugins")]
	[InlineData(@"C:\k & p ^ q\Plugins")]
	[InlineData(@"C:\100% Tools\Plugins")]
	[InlineData(@"C:\!PATH! Tools\Plugins")]
	[InlineData(@"C:\Café résumé\Plugins")]
	[InlineData(@"\\server\share\KeePass\Plugins")]
	[InlineData("")]
	public void IsUnsafeElevatedTarget_AcceptsRealInstallPaths(string path)
		=> Assert.False(PluginInstallLauncher.IsUnsafeElevatedTarget(path));

	[Fact]
	public void IsUnsafeElevatedTarget_AcceptsNull()
		=> Assert.False(PluginInstallLauncher.IsUnsafeElevatedTarget(null));

	[Theory]
	[InlineData("C:\\a%PATH%b\\Plugins")]
	[InlineData("C:\\%TEMP%\\Plugins")]
	[InlineData("C:\\a%%b\\Plugins")]
	[InlineData("C:\\k\"z\\Plugins")]
	public void IsUnsafeElevatedTarget_RejectsPercentPairAndQuote(string path)
		=> Assert.True(PluginInstallLauncher.IsUnsafeElevatedTarget(path));

	[Theory]
	[InlineData("install")]
	[InlineData("remove")]
	public void BuildElevatedArguments_IsACleanQuotedCommandLine(string action)
		=> Assert.Equal(
			$"/d /v:off /c \"\"C:\\pkg\\InstallPlugin.bat\" {action} \"C:\\KeePass\\Plugins\"\"",
			PluginInstallLauncher.BuildElevatedArguments(@"C:\pkg\InstallPlugin.bat", action, @"C:\KeePass\Plugins"));
}
