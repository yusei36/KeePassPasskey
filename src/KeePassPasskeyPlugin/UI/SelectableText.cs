// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Drawing;
using System.Windows.Forms;
using KeePass.UI;

namespace KeePassPasskey.UI;

/// <summary>Read-only text that looks like a label but can be selected and copied. Long text wraps at <c>maxWidth</c>.</summary>
internal sealed class SelectableText : TextBox
{
	private bool _afterDoubleClick;
	private int _doubleClickTime;
	private Point _doubleClickPoint;
	private bool _tripleClick;

	internal SelectableText(string text, Font font, int maxWidth)
	{
		ReadOnly = true;
		BorderStyle = BorderStyle.None;
		BackColor = SystemColors.Control;
		TabStop = false;
		Multiline = true;
		WordWrap = true;
		Anchor = AnchorStyles.Left | AnchorStyles.Top;
		Font = font;
		Text = text ?? string.Empty;
		Width = Math.Min(TextRenderer.MeasureText(Text, Font).Width + DpiUtil.ScaleIntX(8), maxWidth);
		Height = Font.Height;
	}

	protected override void OnHandleCreated(EventArgs e)
	{
		base.OnHandleCreated(e);
		if (TextLength > 0)
			Height = (GetLineFromCharIndex(TextLength - 1) + 1) * Font.Height;
	}

	// Windows reports no triple click, so it is a click that follows a double click on the same spot in time.
	protected override void OnMouseDown(MouseEventArgs e)
	{
		base.OnMouseDown(e);
		if (e.Button != MouseButtons.Left) return;

		var area = SystemInformation.DoubleClickSize;
		_tripleClick = e.Clicks == 1
			&& _afterDoubleClick
			&& unchecked(Environment.TickCount - _doubleClickTime) <= SystemInformation.DoubleClickTime
			&& Math.Abs(e.X - _doubleClickPoint.X) <= area.Width
			&& Math.Abs(e.Y - _doubleClickPoint.Y) <= area.Height;
		if (e.Clicks == 2)
		{
			_afterDoubleClick = true;
			_doubleClickTime = Environment.TickCount;
			_doubleClickPoint = e.Location;
		}
	}

	protected override void OnMouseUp(MouseEventArgs e)
	{
		base.OnMouseUp(e);
		if (!_tripleClick) return;
		_tripleClick = false;
		_afterDoubleClick = false;
		SelectAll();
	}
}
