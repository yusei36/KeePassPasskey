// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using KeePassPasskeyShared.Ipc;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class PipeClientMalformedResponseTests
{
	// Unique per test: the real pipe name would collide with a dev KeePass instance.
	private static string NewPipeName() => "keepass-passkey-test-" + Guid.NewGuid().ToString("N");

	// A pipe read can return short; loop until the caller's count is satisfied.
	private static async Task ReadExactly(Stream stream, byte[] buffer, int count, CancellationToken ct)
	{
		int total = 0;
		while (total < count)
		{
			int read = await stream.ReadAsync(buffer, total, count - total, ct).ConfigureAwait(false);
			if (read == 0) throw new EndOfStreamException();
			total += read;
		}
	}

	// PipeClient only talks to a pipe the current user owns; an elevated runner would otherwise make it Administrators.
	private static PipeSecurity OwnedByCurrentUser()
	{
		var user = WindowsIdentity.GetCurrent().User;
		var security = new PipeSecurity();
		security.SetOwner(user);
		security.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.FullControl, AccessControlType.Allow));
		return security;
	}

	// Serves one canned reply so PipeClient.Send can be driven end to end.
	private static Task ServeOnce(string pipeName, string responseJson, CancellationToken ct, Action<string>? onRequest = null)
	{
		return Task.Run(async () =>
		{
			using (var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1,
									PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, OwnedByCurrentUser()))
			{
				await server.WaitForConnectionAsync(ct);

				var lenBuf = new byte[4];
				await ReadExactly(server, lenBuf, 4, ct);
				int len = lenBuf[0] | (lenBuf[1] << 8) | (lenBuf[2] << 16) | (lenBuf[3] << 24);
				var request = new byte[len];
				await ReadExactly(server, request, len, ct);
				onRequest?.Invoke(Encoding.UTF8.GetString(request));

				var body = Encoding.UTF8.GetBytes(responseJson);
				var outLen = BitConverter.GetBytes((uint)body.Length);
				await server.WriteAsync(outLen, 0, 4, ct);
				await server.WriteAsync(body, 0, body.Length, ct);
				await server.FlushAsync(ct);
				server.WaitForPipeDrain();
			}
		}, ct);
	}

	[Fact]
	public async Task UnknownErrorCode_ReadsAsUnknown_NeverAsSuccess()
	{
		using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
		{
			var pipeName = NewPipeName();
			var server = ServeOnce(pipeName, @"{""type"":""save_settings"",""errorCode"":""some_future_code""}", cts.Token);

			var response = await Task.Run(() => new PipeClient(pipeName: pipeName).SaveSettings(new SaveSettingsRequest()));

			Assert.NotNull(response);
			Assert.Equal(PipeErrorCode.Unknown, response!.ErrorCode);
			await server;
		}
	}

	[Fact]
	public async Task UnknownPingStatus_ReadsAsUnknown()
	{
		using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
		{
			var pipeName = NewPipeName();
			var server = ServeOnce(pipeName, @"{""type"":""ping"",""status"":""future_status"",""version"":""9.0.0""}", cts.Token);

			var response = await Task.Run(() => new PipeClient(pipeName: pipeName).Ping());

			Assert.NotNull(response);
			Assert.Equal(PingStatus.Unknown, response!.Status);
			Assert.Null(response.ErrorCode);
			await server;
		}
	}

	[Fact]
	public async Task MalformedPing_IsTreatedAsNotReady()
	{
		using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
		{
			var pipeName = NewPipeName();
			var server = ServeOnce(pipeName, @"{""type"":""ping"",""status"":", cts.Token);

			var response = await Task.Run(() => new PipeClient(pipeName: pipeName).Ping());

			Assert.NotNull(response);
			Assert.Null(response!.Status);
			Assert.Equal(PipeErrorCode.InternalError, response.ErrorCode);
			await server;
		}
	}

	[Theory]
	[InlineData(@"{""type"":""ping"",""status"":""ready"",""protocolVersion"":1,""version"":""1.3.2""}", PingStatus.IncompatibleVersion)]
	[InlineData(@"{""type"":""ping"",""status"":""no_database"",""protocolVersion"":1}", PingStatus.IncompatibleVersion)]
	[InlineData(@"{""type"":""ping"",""status"":""ready"",""protocolVersion"":1,""version"":""1.4.0""}", PingStatus.Ready)]
	[InlineData(@"{""type"":""ping"",""status"":""no_database"",""protocolVersion"":1,""version"":""1.8.0+abc""}", PingStatus.NoDatabase)]
	public async Task Ping_RewritesStatusOnlyForPluginBelowFloor(string responseJson, PingStatus expected)
	{
		using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
		{
			var pipeName = NewPipeName();
			var server = ServeOnce(pipeName, responseJson, cts.Token);

			var response = await Task.Run(() => new PipeClient(pipeName: pipeName).Ping());

			Assert.Equal(expected, response!.Status);
			await server;
		}
	}

	[Fact]
	public async Task Ping_SendsOwnVersion()
	{
		using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
		{
			var pipeName = NewPipeName();
			string? sent = null;
			var server = ServeOnce(pipeName, @"{""type"":""ping"",""status"":""ready"",""version"":""1.8.0""}", cts.Token, json => sent = json);

			await Task.Run(() => new PipeClient(pipeName: pipeName).Ping());
			await server;

			var request = (PingRequest)Newtonsoft.Json.JsonConvert.DeserializeObject<PipeRequestBase>(sent!)!;
			Assert.Equal(PipeConstants.Version, request.Version);
			Assert.Equal(1, request.ProtocolVersion);
		}
	}

	[Fact]
	public async Task Ping_ErrorResponse_IsNotRewritten()
	{
		using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
		{
			var pipeName = NewPipeName();
			var server = ServeOnce(pipeName, @"{""type"":""ping"",""errorCode"":""internal_error""}", cts.Token);

			var response = await Task.Run(() => new PipeClient(pipeName: pipeName).Ping());

			Assert.Null(response!.Status);
			Assert.Equal(PipeErrorCode.InternalError, response.ErrorCode);
			await server;
		}
	}
}
