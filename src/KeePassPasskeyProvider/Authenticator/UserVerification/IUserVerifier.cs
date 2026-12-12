// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassPasskeyProvider.App.Prompts;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Settings;

namespace KeePassPasskeyProvider.Authenticator.UserVerification;

internal interface IUserVerifier
{
	UserVerificationMode Mode { get; }
	int VerifyForRegistration(RegistrationVerification request, PendingPrompt? pending, CancellationToken cancellation,
		out DatabaseInfo? selectedDatabase, out EntryTargetInfo? selectedEntry);
	int VerifyForSignIn(SignInVerification request, PendingPrompt? pending, CancellationToken cancellation);
}
