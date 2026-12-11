// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Drawing;
using System.Text;
using System.Windows.Forms;
using KeePass.App;
using KeePass.UI;
using KeePass.Util;
using KeePassLib;
using KeePassPasskey.Storage;
using KeePassPasskeyShared.Localization;

namespace KeePassPasskey.UI;

/// <summary>Read-only view of the passkey stored on an entry.</summary>
internal sealed class PasskeyDetailsForm : Form, IGwmWindow
{
	private const string InfoGlyph = "\uE946";

	private readonly int _valueWidth = DpiUtil.ScaleIntX(300);
	private readonly Font _labelFont;
	private readonly Font _idFont;
	private readonly Font _iconFont;
	private readonly WrappingToolTip _toolTip;
	private readonly TableLayoutPanel _table;
	private readonly StringBuilder _summary = new StringBuilder();
	private readonly Button _close;

	private PasskeyDetailsForm(PwEntry entry)
	{
		Text = Strings.KeePass_Details_Title;
		FormBorderStyle = FormBorderStyle.FixedDialog;
		MaximizeBox = false;
		MinimizeBox = false;
		ShowInTaskbar = false;
		StartPosition = FormStartPosition.CenterParent;
		AutoSize = true;
		AutoSizeMode = AutoSizeMode.GrowAndShrink;

		_labelFont = new Font(Font, FontStyle.Bold);
		_idFont = new Font("Consolas", Font.SizeInPoints);
		_iconFont = new Font("Segoe MDL2 Assets", Font.SizeInPoints);
		_toolTip = new WrappingToolTip(Font);

		_table = new TableLayoutPanel
		{
			ColumnCount = 2,
			AutoSize = true,
			AutoSizeMode = AutoSizeMode.GrowAndShrink,
			Padding = new Padding(DpiUtil.ScaleIntX(12)),
		};

		var credential = PasskeyEntryStorage.ExtractCredential(entry, KeePass.Program.MainForm.ActiveDatabase);
		bool hasPrf = credential.PrfSecret != null && !credential.PrfSecret.IsEmpty;

		AddRow(Strings.KeePass_Details_Website_Label, credential.RelyingParty);
		AddRow(Strings.KeePass_Details_UserName_Label, credential.Username);
		AddRow(Strings.KeePass_Details_Algorithm_Label, PasskeyAlgorithmLabel.For(credential.PrivateKey));
		AddRow(Strings.KeePass_Details_CredentialId_Label, credential.CredentialId, _idFont);
		AddRow(Strings.KeePass_Details_UserHandle_Label, credential.UserHandle, _idFont);

		AddHeader(Strings.KeePass_Details_Flags_Header, Strings.KeePass_Details_Flags_Tooltip);
		AddRow(Strings.Common_BackupEligibility_Label, YesNo(credential.BackupEligible), info: Strings.KeePass_Details_BackupEligible_Tooltip);
		AddRow(Strings.Common_BackupState_Label, YesNo(credential.BackupState), info: Strings.KeePass_Details_BackupState_Tooltip);

		AddHeader(Strings.KeePass_Details_Extensions_Header);
		AddRow(Strings.KeePass_Details_Prf_Label, hasPrf ? Strings.KeePass_Details_Prf_Available : Strings.KeePass_Details_Prf_NotAvailable, info: Strings.KeePass_Details_Prf_Tooltip);

		var copy = new Button
		{
			Text = Strings.KeePass_Details_CopyAll_Button,
			AutoSize = true,
			Anchor = AnchorStyles.Left,
			Margin = new Padding(0, DpiUtil.ScaleIntY(12), 0, 0),
		};
		copy.Click += OnCopyAll;
		_close = new Button
		{
			Text = Strings.Common_Close,
			DialogResult = DialogResult.Cancel,
			AutoSize = true,
			Anchor = AnchorStyles.Right,
			Margin = new Padding(0, DpiUtil.ScaleIntY(12), 0, 0),
		};
		int buttonRow = _table.RowCount++;
		_table.Controls.Add(copy, 0, buttonRow);
		_table.Controls.Add(_close, 1, buttonRow);
		AcceptButton = _close;
		CancelButton = _close;

		Controls.Add(_table);
	}

	public bool CanCloseWithoutDataLoss => true;

	internal static void ShowFor(PwEntry entry)
	{
		if (!PasskeyEntryStorage.EntryHasPasskey(entry)) return;
		UIUtil.ShowDialogAndDestroy(new PasskeyDetailsForm(entry));
	}

	protected override void OnLoad(EventArgs e)
	{
		GlobalWindowManager.AddWindow(this, this);
		Icon = AppIcons.Default;
		base.OnLoad(e);
	}

	protected override void OnFormClosed(FormClosedEventArgs e)
	{
		GlobalWindowManager.RemoveWindow(this);
		base.OnFormClosed(e);
	}

	protected override void Dispose(bool disposing)
	{
		base.Dispose(disposing);
		if (!disposing) return;
		_toolTip.Dispose();
		_labelFont.Dispose();
		_idFont.Dispose();
		_iconFont.Dispose();
	}

	private void OnCopyAll(object sender, EventArgs e)
		=> ClipboardUtil.Copy(_summary.ToString().TrimEnd(), false, false, null, null, Handle);

	private void AddRow(string label, string value, Font valueFont = null, string info = null)
	{
		_summary.Append(label).Append(": ").AppendLine(value);
		int row = _table.RowCount++;
		_table.Controls.Add(new SelectableText(label, _labelFont, int.MaxValue), 0, row);

		Control cell = new SelectableText(value, valueFont ?? Font, _valueWidth);
		if (info != null)
			cell = Inline(cell, InfoIcon(info));
		_table.Controls.Add(cell, 1, row);
	}

	private void AddHeader(string text, string info = null)
	{
		_summary.AppendLine().AppendLine(text);
		var title = new Label { Text = text, AutoSize = true, ForeColor = SystemColors.HotTrack, Anchor = AnchorStyles.Left };
		var line = new Label { AutoSize = false, Height = 1, BackColor = SystemColors.ControlLight, Anchor = AnchorStyles.Left | AnchorStyles.Right };

		var header = new TableLayoutPanel
		{
			ColumnCount = 3,
			AutoSize = true,
			Dock = DockStyle.Fill,
			Margin = new Padding(0, DpiUtil.ScaleIntY(10), 0, DpiUtil.ScaleIntY(2)),
		};
		header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
		header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
		header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
		header.Controls.Add(title, 0, 0);
		if (info != null)
			header.Controls.Add(InfoIcon(info), 1, 0);
		header.Controls.Add(line, 2, 0);

		int row = _table.RowCount++;
		_table.Controls.Add(header, 0, row);
		_table.SetColumnSpan(header, 2);
	}

	private Label InfoIcon(string info)
	{
		var icon = new Label
		{
			Text = InfoGlyph,
			Font = _iconFont,
			ForeColor = SystemColors.HotTrack,
			AutoSize = true,
			Anchor = AnchorStyles.Left,
			Margin = new Padding(0, DpiUtil.ScaleIntY(2), 0, 0),
			Cursor = Cursors.Help,
			AccessibleName = info,
		};
		_toolTip.SetToolTip(icon, info);
		return icon;
	}

	private static FlowLayoutPanel Inline(params Control[] controls)
	{
		var panel = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = Padding.Empty };
		panel.Controls.AddRange(controls);
		return panel;
	}

	private static string YesNo(bool value) => value ? Strings.KeePass_Details_Yes : Strings.KeePass_Details_No;
}
