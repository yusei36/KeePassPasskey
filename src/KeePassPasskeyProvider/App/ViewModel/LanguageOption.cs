// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
namespace KeePassPasskeyProvider.App.ViewModel;

public sealed record LanguageOption(string? Name, string DisplayName, bool IsUnreviewed = false);
