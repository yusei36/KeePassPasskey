// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassPasskeyShared.Settings;

namespace KeePassPasskey.Storage.Migrations;

// Must give the same result when run twice: previews and Debug builds rank below their final release and run it again.
internal interface ISettingsMigration
{
	string Version { get; }

	string Description { get; }

	void Apply(KeePassPasskeySettings settings);
}
