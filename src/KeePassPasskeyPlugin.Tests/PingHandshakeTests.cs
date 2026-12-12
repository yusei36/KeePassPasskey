// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using KeePassPasskey.Ipc;
using KeePassPasskeyShared.Ipc;
using Newtonsoft.Json;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class PingHandshakeTests
{
	[Fact]
	public void CurrentApp_DatabaseOpen_ReturnsReady()
	{
		var r = RequestHandler.BuildPingResponse(PipeConstants.Version, databaseOpen: true);
		Assert.Equal(PingStatus.Ready, r.Status);
	}

	[Fact]
	public void CurrentApp_NoDatabase_ReturnsNoDatabase()
	{
		var r = RequestHandler.BuildPingResponse(PipeConstants.Version, databaseOpen: false);
		Assert.Equal(PingStatus.NoDatabase, r.Status);
	}

	[Theory]
	[InlineData("1.4.0+abc123")]
	[InlineData("1.8.0")]
	public void AppAtOrAboveFloor_ReturnsReady(string appVersion)
	{
		var r = RequestHandler.BuildPingResponse(appVersion, databaseOpen: true);
		Assert.Equal(PingStatus.Ready, r.Status);
	}

	[Theory]
	[InlineData("1.3.2+abc123")]
	[InlineData(null)]
	[InlineData("unknown")]
	public void AppBelowFloor_ReturnsIncompatibleVersion(string? appVersion)
	{
		var r = RequestHandler.BuildPingResponse(appVersion!, databaseOpen: true);
		Assert.Equal(PingStatus.IncompatibleVersion, r.Status);
	}

	[Fact]
	public void Response_CarriesVersionAndFrozenProtocolVersion()
	{
		var r = RequestHandler.BuildPingResponse(PipeConstants.Version, databaseOpen: true);
		Assert.Equal(PipeConstants.Version, r.Version);
		Assert.Equal(1, r.ProtocolVersion);
	}

	[Fact]
	public void PingWithoutVersion_DeserializesToNull()
	{
		var req = (PingRequest)JsonConvert.DeserializeObject<PipeRequestBase>(@"{""type"":""ping"",""protocolVersion"":1}")!;
		Assert.Null(req.Version);
	}

	[Fact]
	public void SerializedRequest_CarriesProtocolVersion()
	{
		var json = JsonConvert.SerializeObject(new PingRequest { ProtocolVersion = PipeConstants.ProtocolVersion });
		var round = JsonConvert.DeserializeObject<PipeRequestBase>(json)!;
		Assert.Equal(PipeConstants.ProtocolVersion, round.ProtocolVersion);
	}
}
