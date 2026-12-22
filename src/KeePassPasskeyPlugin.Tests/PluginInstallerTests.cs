// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using KeePassPasskeyShared.Update;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public sealed class PluginInstallerTests : IDisposable
{
	private readonly string _root = Path.Combine(Path.GetTempPath(), "kpp-installer-" + Guid.NewGuid().ToString("N"));
	private readonly string _source;
	private readonly string _plugins;
	private readonly string _target;
	private readonly string _backup;

	public PluginInstallerTests()
	{
		Directory.CreateDirectory(_root);
		_source = Path.Combine(_root, "bundled.dll");
		_plugins = Path.Combine(_root, "Plugins");
		_target = Path.Combine(_plugins, PluginInstaller.PluginDllName);
		_backup = _target + PluginInstaller.BackupSuffix;
		File.WriteAllText(_source, "new");
	}

	public void Dispose() => Directory.Delete(_root, recursive: true);

	private void WriteInstalled(string content)
	{
		Directory.CreateDirectory(_plugins);
		File.WriteAllText(_target, content);
	}

	[Fact]
	public void Install_CreatesAMissingPluginsFolder()
	{
		Assert.Equal(PluginInstallResult.Success, PluginInstaller.Install(_source, _plugins, out string error));

		Assert.Null(error);
		Assert.Equal("new", File.ReadAllText(_target));
	}

	[Fact]
	public void Install_ReplacesAnOlderPluginAndLeavesNoBackup()
	{
		WriteInstalled("old");
		File.WriteAllText(_backup, "older");

		Assert.Equal(PluginInstallResult.Success, PluginInstaller.Install(_source, _plugins, out _));

		Assert.Equal("new", File.ReadAllText(_target));
		Assert.False(File.Exists(_backup));
	}

	[Fact]
	public void Install_ReplacesALoadedPluginAndTheNextInstallDeletesItsBackup()
	{
		Directory.CreateDirectory(_plugins);
		File.Copy(typeof(PeterO.Cbor.CBORObject).Assembly.Location, _target);

		using (new LoadedDll(_target))
		{
			Assert.Equal(PluginInstallResult.Success, PluginInstaller.Install(_source, _plugins, out _));
			Assert.Equal("new", File.ReadAllText(_target));
			Assert.True(File.Exists(_backup));
		}

		Assert.Equal(PluginInstallResult.Success, PluginInstaller.Install(_source, _plugins, out _));
		Assert.False(File.Exists(_backup));
	}

	[Fact]
	public void Install_PutsTheOldPluginBackWhenTheCopyFails()
	{
		WriteInstalled("old");

		using (new FileStream(_source, FileMode.Open, FileAccess.Read, FileShare.None))
			Assert.Equal(PluginInstallResult.Failed, PluginInstaller.Install(_source, _plugins, out string error));

		Assert.Equal("old", File.ReadAllText(_target));
		Assert.False(File.Exists(_backup));
	}

	[Fact]
	public void Install_WithoutASource_TouchesNothing()
	{
		WriteInstalled("old");

		Assert.Equal(PluginInstallResult.SourceMissing,
			PluginInstaller.Install(Path.Combine(_root, "missing.dll"), _plugins, out string error));

		Assert.NotNull(error);
		Assert.Equal("old", File.ReadAllText(_target));
	}

	[Fact]
	public void Remove_DeletesThePluginAndItsBackup()
	{
		WriteInstalled("old");
		File.WriteAllText(_backup, "older");

		Assert.Equal(PluginInstallResult.Success, PluginInstaller.Remove(_plugins, out _));

		Assert.Empty(Directory.GetFiles(_plugins));
	}

	[Fact]
	public void Remove_SucceedsWhileTheBackupIsStillLoaded()
	{
		WriteInstalled("new");
		File.Copy(typeof(PeterO.Cbor.CBORObject).Assembly.Location, _backup);

		using (new LoadedDll(_backup))
			Assert.Equal(PluginInstallResult.Success, PluginInstaller.Remove(_plugins, out _));

		Assert.False(File.Exists(_target));
		Assert.True(File.Exists(_backup));
	}

	[Fact]
	public void Remove_ReportsAMissingFolder()
		=> Assert.Equal(PluginInstallResult.TargetInvalid, PluginInstaller.Remove(_plugins, out _));

	// Maps the file as an image, as a running KeePass does: it can be renamed but not deleted.
	private sealed class LoadedDll : IDisposable
	{
		private const uint DONT_RESOLVE_DLL_REFERENCES = 0x1;
		private readonly IntPtr _module;

		internal LoadedDll(string path)
		{
			_module = LoadLibraryEx(path, IntPtr.Zero, DONT_RESOLVE_DLL_REFERENCES);
			if (_module == IntPtr.Zero) throw new Win32Exception();
			Assert.Throws<UnauthorizedAccessException>(() => File.Delete(path));
		}

		public void Dispose() => FreeLibrary(_module);

		[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
		private static extern IntPtr LoadLibraryEx(string path, IntPtr file, uint flags);

		[DllImport("kernel32.dll")]
		private static extern bool FreeLibrary(IntPtr module);
	}
}
