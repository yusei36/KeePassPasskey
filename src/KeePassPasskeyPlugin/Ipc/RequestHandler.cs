// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Windows.Forms;
using KeePass;
using KeePass.Forms;
using KeePass.Plugins;
using KeePass.UI;
using KeePassPasskey.Passkey;
using KeePassPasskey.Storage;
using KeePassPasskey.UI;
using KeePassPasskey.Update;
using KeePassPasskeyShared;
using KeePassPasskeyShared.Ipc;
using KeePassPasskeyShared.Passkey;
using Newtonsoft.Json;

namespace KeePassPasskey.Ipc;

internal sealed class RequestHandler
{
	private readonly IPluginHost _host;
	private readonly PasskeyEntryStorage _passkeyStorage;
	private readonly SettingsStorage _settingsStorage;

	internal RequestHandler(IPluginHost host, PasskeyEntryStorage passkeyStorage, SettingsStorage settingsStorage)
	{
		_host = host;
		_passkeyStorage = passkeyStorage;
		_settingsStorage = settingsStorage;
	}

	internal string Handle(string json)
	{
		PipeRequestBase req;
		try
		{
			req = JsonConvert.DeserializeObject<PipeRequestBase>(json);
		}
		catch (Exception ex)
		{
			return JsonConvert.SerializeObject(new PipeResponseBase { ErrorCode = PipeErrorCode.InternalError, ErrorMessage = "Failed to parse request: " + ex.Message });
		}

		var versionError = CheckProtocolVersion(req);
		if (versionError != null) return JsonConvert.SerializeObject(versionError);

		try
		{
			PipeResponseBase response = req switch
			{
				PingRequest r => HandlePing(r),
				GetCredentialsRequest r => HandleGetCredentials(r),
				GetDatabasesRequest r => HandleGetDatabases(r),
				FindMatchingEntriesRequest r => HandleFindMatchingEntries(r),
				MakeCredentialRequest r => HandleMakeCredential(r),
				GetAssertionRequest r => HandleGetAssertion(r),
				GetSettingsRequest r => HandleGetSettings(r),
				SaveSettingsRequest r => HandleSaveSettings(r),
				UnlockDatabaseRequest r => HandleUnlockDatabase(r),
				_ => new PipeResponseBase { ErrorCode = PipeErrorCode.InternalError, ErrorMessage = "Unknown request type: " + req.Type }
			};
			return JsonConvert.SerializeObject(response);
		}
		catch (Exception ex)
		{
			return JsonConvert.SerializeObject(new PipeResponseBase { ErrorCode = PipeErrorCode.InternalError, ErrorMessage = ex.Message });
		}
	}

	/// <summary>Returns null when the request may proceed. Ping is exempt so a mismatched peer still learns our version.</summary>
	internal static PipeResponseBase CheckProtocolVersion(PipeRequestBase req)
	{
		if (req is PingRequest || !req.ProtocolVersion.HasValue) return null;
		if (req.ProtocolVersion.Value == PipeConstants.ProtocolVersion) return null;

		return new PipeResponseBase
		{
			ErrorCode = PipeErrorCode.IncompatibleVersion,
			ErrorMessage = $"Protocol version mismatch: client {req.ProtocolVersion.Value}, plugin {PipeConstants.ProtocolVersion}. Update KeePass and the passkey provider to the same version."
		};
	}

	private PingResponse HandlePing(PingRequest req)
		=> BuildPingResponse(req.ProtocolVersion ?? 0, IsDatabaseOpen());

	internal static PingResponse BuildPingResponse(int clientProtocolVersion, bool databaseOpen)
	{
		var status = clientProtocolVersion != PipeConstants.ProtocolVersion
			? PingStatus.IncompatibleVersion
			: databaseOpen ? PingStatus.Ready : PingStatus.NoDatabase;
		return new PingResponse
		{
			Status = status,
			ProtocolVersion = PipeConstants.ProtocolVersion,
			PluginPath = PluginLocation.DirectoryPath,
		};
	}

	private GetCredentialsResponse HandleGetCredentials(GetCredentialsRequest req)
	{
		if (!IsDatabaseOpen())
			return new GetCredentialsResponse { ErrorCode = PipeErrorCode.DbLocked, ErrorMessage = "No database open" };

		var all = _passkeyStorage.GetAllCredentials();
		var infos = new List<CredentialInfo>(all.Count);
		bool nameDatabases = OpenDatabaseCount() > 1;
		foreach (var c in all)
		{
			if (!string.IsNullOrEmpty(req.RpId) && c.RelyingParty != req.RpId)
				continue;
			if (req.AllowCredentials != null && req.AllowCredentials.Count > 0
				&& !req.AllowCredentials.Contains(c.CredentialId))
				continue;

			infos.Add(new CredentialInfo
			{
				CredentialId = c.CredentialId,
				RpId = c.RelyingParty,
				UserHandle = c.UserHandle,
				UserName = c.Username,
				Title = c.Title,
				DatabaseName = nameDatabases ? c.DatabaseName : null,
				Icon = req.OmitIcons ? null : c.Icon
			});
		}

		return new GetCredentialsResponse { Credentials = infos };
	}

	private int OpenDatabaseCount()
	{
		int count = 0;
		foreach (var doc in _host.MainWindow.DocumentManager.Documents)
		{
			if (doc.Database?.IsOpen == true) count++;
		}
		return count;
	}

	private GetDatabasesResponse HandleGetDatabases(GetDatabasesRequest req)
	{
		var databases = new List<DatabaseInfo>();
		foreach (var doc in _host.MainWindow.DocumentManager.Documents)
		{
			if (doc.Database == null || !doc.Database.IsOpen) continue;
			var info = MakeDatabaseInfo(doc.Database);
			if (databases.Any(d => d.Id == info.Id && d.Name == info.Name))
			{
				Log.Warn($"Database {LogRedaction.Text(info.Name)} (UUID {LogRedaction.Id(info.Id)}) is open more than once");
				continue;
			}
			if (databases.Any(d => d.Id == info.Id))
				Log.Warn($"Two open databases share root group UUID {LogRedaction.Id(info.Id)}; disambiguating by name");
			databases.Add(info);
		}
		if (databases.Count == 0 && _host.Database?.IsOpen == true)
			databases.Add(MakeDatabaseInfo(_host.Database));
		return new GetDatabasesResponse { Databases = databases };
	}

	private static DatabaseInfo MakeDatabaseInfo(KeePassLib.PwDatabase db)
	{
		string id = db.RootGroup.Uuid.ToHexString();
		string name = db.Name;
		return new DatabaseInfo { Id = id, Name = string.IsNullOrEmpty(name) ? "(unnamed)" : name };
	}

	private FindMatchingEntriesResponse HandleFindMatchingEntries(FindMatchingEntriesRequest req)
	{
		if (!IsDatabaseOpen())
			return new FindMatchingEntriesResponse { ErrorCode = PipeErrorCode.DbLocked, ErrorMessage = "No database open" };

		if (string.IsNullOrEmpty(req.RpId))
			return new FindMatchingEntriesResponse { ErrorCode = PipeErrorCode.InternalError, ErrorMessage = "rpId is required" };

		return new FindMatchingEntriesResponse
		{
			Entries = _passkeyStorage.FindMatchingEntries(req.RpId),
		};
	}

	private MakeCredentialResponse HandleMakeCredential(MakeCredentialRequest req)
	{
		if (!IsDatabaseOpen())
			return new MakeCredentialResponse { ErrorCode = PipeErrorCode.DbLocked, ErrorMessage = "No database open" };

		if (string.IsNullOrEmpty(req.RpId))
			return new MakeCredentialResponse { ErrorCode = PipeErrorCode.InternalError, ErrorMessage = "rpId is required" };

		// excludeCredentials duplicate check against the selected target (scoped by setting).
		if (_passkeyStorage.HasExcludeCredential(req.RpId, req.ExcludeCredentials, req.TargetDatabase, req.TargetEntry))
			return new MakeCredentialResponse { ErrorCode = PipeErrorCode.Duplicate, ErrorMessage = "Credential already exists for this RP" };

		var settings = _settingsStorage.Load();
		var chosenAlg = AlgorithmSelector.Select(req.PubKeyCredParams, settings.AlgorithmSelectionMode, settings.AlgorithmPreferences, _settingsStorage.IsEnforced);
		if (chosenAlg == null)
			return new MakeCredentialResponse { ErrorCode = PipeErrorCode.UnsupportedAlgorithm, ErrorMessage = "No enabled algorithm in pubKeyCredParams" };

		// Generate key pair and COSE key
		var (privateKey, pubComponents) = PasskeyKeyHelper.GenerateKeyPair(chosenAlg.Value);
		var coseKeyBytes = PasskeyKeyHelper.BuildCoseKey(chosenAlg.Value, pubComponents);

		// Generate 32-byte random credential ID
		var credentialIdBytes = new byte[32];
		using (var rng = new RNGCryptoServiceProvider())
			rng.GetBytes(credentialIdBytes);
		var credentialId = Base64Url.Encode(credentialIdBytes);

		// Backup flags from settings (BS implies BE)
		bool backupEligible = settings.NewPasskeyBackupEligible;
		bool backupState = settings.NewPasskeyBackupState && backupEligible;

		var credential = new PasskeyCredential
		{
			CredentialId = credentialId,
			PrivateKey = privateKey,
			RelyingParty = req.RpId,
			RpName = req.RpName,
			UserHandle = req.UserId ?? "",
			Username = req.UserName ?? "",
			Origin = string.IsNullOrEmpty(req.RpId) ? "" : "https://" + req.RpId,
			BackupEligible = backupEligible,
			BackupState = backupState,
			PrfSecret = settings.CreatePrfSecret ? PrfSecret.Generate() : null,
		};

		bool saved = req.TargetEntry != null
			? _passkeyStorage.AddPasskeyToExistingEntry(credential, req.TargetEntry)
			: _passkeyStorage.CreatePasskeyEntry(credential, req.TargetDatabase);
		if (!saved)
			return new MakeCredentialResponse { ErrorCode = PipeErrorCode.InternalError, ErrorMessage = "Failed to save passkey to KeePass entry" };

		return new MakeCredentialResponse
		{
			CredentialId = credentialId,
			CoseKey = Base64Url.Encode(coseKeyBytes),
			BackupEligible = backupEligible,
			BackupState = backupState,
			PrfEnabled = credential.PrfSecret != null,
		};
	}

	private GetAssertionResponse HandleGetAssertion(GetAssertionRequest req)
	{
		if (!IsDatabaseOpen())
			return new GetAssertionResponse { ErrorCode = PipeErrorCode.DbLocked, ErrorMessage = "No database open" };

		if (string.IsNullOrEmpty(req.RpId))
			return new GetAssertionResponse { ErrorCode = PipeErrorCode.InternalError, ErrorMessage = "rpId is required" };

		if (string.IsNullOrEmpty(req.ClientDataHash))
			return new GetAssertionResponse { ErrorCode = PipeErrorCode.InternalError, ErrorMessage = "clientDataHash is required" };

		// Find matching credential
		List<PasskeyCredential> candidates;
		if (req.AllowCredentials != null && req.AllowCredentials.Count > 0)
			candidates = _passkeyStorage.FindByRpIdAndCredentialIds(req.RpId, req.AllowCredentials);
		else
			candidates = _passkeyStorage.FindByRpId(req.RpId);

		if (candidates.Count == 0)
			return new GetAssertionResponse { ErrorCode = PipeErrorCode.NotFound, ErrorMessage = "No matching credential found for rpId: " + req.RpId };

		return BuildAssertionResponse(req, candidates[0]);
	}

	internal static GetAssertionResponse BuildAssertionResponse(GetAssertionRequest req, PasskeyCredential credential)
	{
		var authData = AuthenticatorData.BuildForAuthentication(req.RpId, 0, credential.BackupEligible, credential.BackupState);

		var clientDataHashBytes = Convert.FromBase64String(req.ClientDataHash);
		var dataToSign = new byte[authData.Length + clientDataHashBytes.Length];
		Array.Copy(authData, 0, dataToSign, 0, authData.Length);
		Array.Copy(clientDataHashBytes, 0, dataToSign, authData.Length, clientDataHashBytes.Length);

		// Sign with private key
		var signature = PasskeyKeyHelper.Sign(credential.PrivateKey, dataToSign);

		var response = new GetAssertionResponse
		{
			CredentialId = credential.CredentialId,
			AuthenticatorData = Convert.ToBase64String(authData),
			Signature = Convert.ToBase64String(signature),
			UserHandle = credential.UserHandle ?? "",
			UserName = credential.Username ?? "",
			UserDisplayName = string.IsNullOrEmpty(credential.Title) ? (credential.Username ?? "") : credential.Title
		};
		AddPrfOutputs(req, credential, response);
		return response;
	}

	// An evalByCredential entry for this passkey wins over eval, and an invalid one never falls back to it.
	private static void AddPrfOutputs(GetAssertionRequest req, PasskeyCredential credential, GetAssertionResponse response)
	{
		PrfSaltsDto chosen = null;
		if (req.PrfEvalByCredential != null && credential.CredentialId != null)
			req.PrfEvalByCredential.TryGetValue(credential.CredentialId, out chosen);
		chosen ??= req.PrfEval;
		if (chosen == null) return;

		var salts = chosen.ToSalts();
		if (!salts.IsValid)
		{
			Log.Warn($"PRF eval for {req.RpId} is malformed, no PRF result");
			return;
		}
		if (credential.PrfSecret == null || credential.PrfSecret.IsEmpty)
		{
			Log.Info($"PRF requested for {req.RpId}, passkey has no PRF secret");
			return;
		}
		if (!PrfSecret.TryEvaluate(credential.PrfSecret, salts, out var output1, out var output2, out string error))
		{
			Log.Warn($"PRF secret of the passkey for {req.RpId} is invalid ({error}), no PRF result");
			return;
		}
		response.PrfOutput1 = Base64Url.Encode(output1);
		response.PrfOutput2 = output2 != null ? Base64Url.Encode(output2) : null;
	}

	private GetSettingsResponse HandleGetSettings(GetSettingsRequest req)
	{
		return new GetSettingsResponse
		{
			Settings = _settingsStorage.Load(),
			SettingsEnforced = _settingsStorage.IsEnforced,
		};
	}

	private SaveSettingsResponse HandleSaveSettings(SaveSettingsRequest req)
	{
		_settingsStorage.Save(req.Settings);
		Log.Configure(Log.LogFilePath, req.Settings.LogLevel);
		return new SaveSettingsResponse();
	}

	private UnlockDatabaseResponse HandleUnlockDatabase(UnlockDatabaseRequest req)
	{
		bool busy = false;
		if (!IsDatabaseOpen())
		{
			var mw = _host.MainWindow;
			if (mw.InvokeRequired)
				mw.Invoke(new MethodInvoker(() => busy = !TryPromptUnlock(mw, req.BringToFront)));
			else
				busy = !TryPromptUnlock(mw, req.BringToFront);
		}
		bool unlocked = IsDatabaseOpen();
		return new UnlockDatabaseResponse { Unlocked = unlocked, Busy = busy && !unlocked };
	}

	/// <summary>
	/// Brings KeePass to the front, then runs its own unlock path, the one its remote unlock message
	/// takes: show the key prompt for the active locked document. Returns once the prompt closes.
	/// False when KeePass shows a dialog, so the caller can ask again once it has closed.
	/// </summary>
	private static bool TryPromptUnlock(MainForm mw, bool bringToFront)
	{
		// A dialog is already open, possibly the key prompt itself; a second one on top would only confuse.
		if (mw.UIIsInteractionBlocked() || GlobalWindowManager.WindowCount > 0)
		{
			if (bringToFront)
			{
				Log.Info("KeePass is busy with a dialog, bringing it to the front");
				KeePassForeground.BringToFront(mw, GlobalWindowManager.TopWindow);
			}
			return false;
		}

		var locked = mw.DocumentManager.Documents.FirstOrDefault(mw.IsFileLocked);
		if (locked == null)
		{
			Log.Info("No locked database to unlock");
			return true;
		}

		if (mw.DocumentManager.ActiveDocument != locked)
			mw.MakeDocumentActive(locked);

		Log.Info("Prompting to unlock the database");
		var previous = KeePassForeground.BringToFront(mw);
		mw.ProcessAppMessage((IntPtr)Program.AppMessage.Unlock, IntPtr.Zero);
		KeePassForeground.Restore(previous);
		return true;
	}

	private bool IsDatabaseOpen()
	{
		foreach (var doc in _host.MainWindow.DocumentManager.Documents)
			if (doc.Database != null && doc.Database.IsOpen) return true;
		return _host.Database != null && _host.Database.IsOpen;
	}
}
