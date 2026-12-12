// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using Newtonsoft.Json;

namespace KeePassPasskeyShared.Settings;

[Flags]
[JsonConverter(typeof(SettingsEnumConverter))]
public enum UserVerificationMode
{
	None = 0,
	WindowsHello = 1,
	Notification = 2,
	Both = WindowsHello | Notification,
}
