// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassPasskeyShared;

namespace KeePassPasskeyProvider.Authenticator;

// Lets only one process at a time push registration details or write AuthenticatorSettingsStore.
internal sealed class RegistrationLock : IDisposable
{
	private readonly Mutex _mutex;
	private readonly bool _held;

	private RegistrationLock(Mutex mutex, bool held)
	{
		_mutex = mutex;
		_held = held;
	}

	public static RegistrationLock Acquire()
	{
		var mutex = new Mutex(false, PluginConstants.RegistrationMutexName);
		bool held;
		try
		{
			held = mutex.WaitOne(TimeSpan.FromSeconds(15));
		}
		catch (AbandonedMutexException)
		{
			held = true;
		}
		if (!held) Log.Warn("Timed out waiting for the registration lock; continuing without it");
		return new RegistrationLock(mutex, held);
	}

	public void Dispose()
	{
		if (_held)
		{
			try { _mutex.ReleaseMutex(); } catch { }
		}
		_mutex.Dispose();
	}
}
