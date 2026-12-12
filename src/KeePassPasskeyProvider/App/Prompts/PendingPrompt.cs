// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Threading;

namespace KeePassPasskeyProvider.App.Prompts;

internal sealed class PendingPrompt : IDisposable
{
	private readonly Lock _gate = new();
	private PromptWindow? _window;
	private CancellationTokenRegistration _cancellation;
	private bool _disposed;

	internal void Attach(PromptWindow window, CancellationToken cancellation)
	{
		lock (_gate)
		{
			if (_disposed)
			{
				Close(window);
				return;
			}
			_window = window;
		}

		var registration = cancellation.Register(Dispose);
		lock (_gate)
		{
			if (!_disposed)
			{
				_cancellation = registration;
				return;
			}
		}
		registration.Unregister();
	}

	public void Dispose()
	{
		PromptWindow? window;
		CancellationTokenRegistration registration;
		lock (_gate)
		{
			if (_disposed) return;
			_disposed = true;
			window = _window;
			_window = null;
			registration = _cancellation;
		}
		registration.Unregister();
		if (window != null) Close(window);
	}

	private static void Close(PromptWindow window) => Dispatcher.UIThread.Post(window.CloseAfterPending);
}
