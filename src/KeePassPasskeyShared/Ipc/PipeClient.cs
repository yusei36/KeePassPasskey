// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using Newtonsoft.Json;

namespace KeePassPasskeyShared.Ipc;

/// <summary>
/// Synchronous named-pipe client for the KeePass passkey plugin IPC protocol.
/// Wire format: [4-byte LE uint32 length][UTF-8 JSON body]
/// Returns null when the pipe is unavailable (KeePass not running).
/// </summary>
public sealed class PipeClient
{
	private const int ConnectTimeoutMs = 2000;
	private const int MaxMessageBytes = 1024 * 1024; // 1 MB sanity limit

	private readonly Action<string> _logger;
	private readonly string _pipeName;

	public PipeClient(Action<string> logger = null, string pipeName = null)
	{
		_logger = logger;
		_pipeName = pipeName;
	}

	public PingResponse Ping()
	{
		var response = Send<PingResponse>(new PingRequest { Version = PipeConstants.Version });
		if (response != null && response.ErrorCode == null && response.Status != null
			&& PipeConstants.IsBelowPeerFloor(response.Version))
		{
			_logger?.Invoke($"Plugin {response.Version ?? "(no version)"} is below the minimum {PipeConstants.MinPeerVersion}");
			response.Status = PingStatus.IncompatibleVersion;
		}
		return response;
	}

	public GetCredentialsResponse GetCredentials(GetCredentialsRequest request)
		=> Send<GetCredentialsResponse>(request);

	public GetDatabasesResponse GetDatabases()
		=> Send<GetDatabasesResponse>(new GetDatabasesRequest());

	public FindMatchingEntriesResponse FindMatchingEntries(FindMatchingEntriesRequest request)
		=> Send<FindMatchingEntriesResponse>(request);

	public MakeCredentialResponse MakeCredential(MakeCredentialRequest request)
		=> Send<MakeCredentialResponse>(request);

	public GetAssertionResponse GetAssertion(GetAssertionRequest request)
		=> Send<GetAssertionResponse>(request);

	public GetSettingsResponse GetSettings()
		=> Send<GetSettingsResponse>(new GetSettingsRequest());

	public SaveSettingsResponse SaveSettings(SaveSettingsRequest request)
		=> Send<SaveSettingsResponse>(request);

	/// <summary>Blocks until the user closes KeePass's unlock prompt.</summary>
	public UnlockDatabaseResponse UnlockDatabase(bool bringToFront)
		=> Send<UnlockDatabaseResponse>(new UnlockDatabaseRequest { BringToFront = bringToFront });

#if NET5_0_OR_GREATER
	[System.Diagnostics.CodeAnalysis.UnconditionalSuppressMessage("Trimming", "IL2026", Justification = "TrimMode=partial keeps our types intact; IsTrimmable=false keeps Json.NET intact.")]
#endif
	private TResponse Send<TResponse>(PipeRequestBase request) where TResponse : PipeResponseBase, new()
	{
		request.ProtocolVersion = PipeConstants.ProtocolVersion;
		try
		{
			using (var pipe = new NamedPipeClientStream(".", _pipeName ?? ResolvePipeName(), PipeDirection.InOut))
			{
				pipe.Connect(ConnectTimeoutMs);

				var owner = PipeOwner.Get(pipe.SafePipeHandle, out string ownerError);
				if (owner == null || !PipeOwner.IsAccepted(owner))
				{
					Log.Warn($"Refusing the pipe server: owned by {owner?.Value ?? ownerError}, not by the current user", nameof(PipeClient));
					return null;
				}

				string requestJson = JsonConvert.SerializeObject(request);
				byte[] requestBytes = Encoding.UTF8.GetBytes(requestJson);
				_logger?.Invoke($">> {LogRedaction.Json(requestJson)}");
				WriteMessage(pipe, requestBytes);

				byte[] responseBytes = ReadMessage(pipe, request.Type);
				string responseJson = Encoding.UTF8.GetString(responseBytes);
				_logger?.Invoke($"<< {LogRedaction.Json(responseJson)}");
				return JsonConvert.DeserializeObject<TResponse>(responseJson);
			}
		}
		catch (JsonException ex)
		{
			_logger?.Invoke($"{ex.GetType().Name}: {ex.Message}");
			return new TResponse
			{
				ErrorCode = PipeErrorCode.InternalError,
				ErrorMessage = $"Could not read the response from KeePass, which may mean the plugin and provider versions are incompatible: {ex.Message}"
			};
		}
		catch (Exception ex)
		{
			_logger?.Invoke($"{ex.GetType().Name}: {ex.Message}");
			return null;
		}
	}

	/// <summary>
	/// The per-user name, or the legacy name when only that one exists (plugins up to 1.7.0). Resolved
	/// per request, since KeePass (and with it the plugin) may start or be updated after this client.
	/// </summary>
	private static string ResolvePipeName()
	{
		if (!PipeExists(PipeConstants.PipeName) && PipeExists(PipeConstants.LegacyPipeName))
			return PipeConstants.LegacyPipeName;
		return PipeConstants.PipeName;
	}

	// WaitNamedPipe does not connect, so probing takes no instance from the server. It fails with
	// ERROR_FILE_NOT_FOUND only when no pipe of that name exists; busy instances time out instead.
	private static bool PipeExists(string name)
		=> WaitNamedPipe(@"\\.\pipe\" + name, 1) || Marshal.GetLastWin32Error() != ERROR_FILE_NOT_FOUND;

	private const int ERROR_FILE_NOT_FOUND = 2;

	[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
	private static extern bool WaitNamedPipe(string name, uint timeout);

	private static void WriteMessage(NamedPipeClientStream pipe, byte[] json)
	{
		uint length = (uint)json.Length;
		byte[] lenBuf = new byte[4];
		lenBuf[0] = (byte)(length & 0xFF);
		lenBuf[1] = (byte)((length >> 8) & 0xFF);
		lenBuf[2] = (byte)((length >> 16) & 0xFF);
		lenBuf[3] = (byte)((length >> 24) & 0xFF);
		pipe.Write(lenBuf, 0, 4);
		pipe.Write(json, 0, json.Length);
		pipe.Flush();
	}

	private static byte[] ReadMessage(NamedPipeClientStream pipe, string requestType)
	{
		byte[] lenBuf = new byte[4];
		ReadExact(pipe, lenBuf, 4);
		uint length = (uint)(lenBuf[0] | (lenBuf[1] << 8) | (lenBuf[2] << 16) | (lenBuf[3] << 24));

		if (length == 0 || length > MaxMessageBytes)
		{
			Log.Warn($"Invalid {requestType} response length: {length} bytes, the limit is {MaxMessageBytes}", nameof(PipeClient));
			throw new IOException($"PipeClient: invalid message length {length}");
		}

		byte[] buf = new byte[length];
		ReadExact(pipe, buf, (int)length);
		return buf;
	}

	private static void ReadExact(NamedPipeClientStream pipe, byte[] buffer, int count)
	{
		int totalRead = 0;
		while (totalRead < count)
		{
			int n = pipe.Read(buffer, totalRead, count - totalRead);
			if (n == 0) throw new IOException("PipeClient: unexpected end of stream");
			totalRead += n;
		}
	}
}
