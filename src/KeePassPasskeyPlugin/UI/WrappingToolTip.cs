// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Drawing;
using System.Windows.Forms;
using KeePass.UI;

namespace KeePassPasskey.UI;

/// <summary>Tool tip that wraps long text, including languages written without spaces.</summary>
internal sealed class WrappingToolTip : ToolTip
{
	private const TextFormatFlags Format = TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix;

	private readonly Font _font;
	private readonly int _maxWidth = DpiUtil.ScaleIntX(320);
	private readonly int _padding = DpiUtil.ScaleIntX(4);

	internal WrappingToolTip(Font font)
	{
		_font = font;
		OwnerDraw = true;
		AutoPopDelay = 30000;
		InitialDelay = 300;
		Popup += OnPopup;
		Draw += OnDraw;
	}

	private void OnPopup(object sender, PopupEventArgs e)
	{
		var size = TextRenderer.MeasureText(GetToolTip(e.AssociatedControl), _font, new Size(_maxWidth, 0), Format);
		e.ToolTipSize = new Size(size.Width + 2 * _padding, size.Height + 2 * _padding);
	}

	private void OnDraw(object sender, DrawToolTipEventArgs e)
	{
		e.DrawBackground();
		e.DrawBorder();
		TextRenderer.DrawText(e.Graphics, e.ToolTipText, _font, Rectangle.Inflate(e.Bounds, -_padding, -_padding), SystemColors.InfoText, Format);
	}
}
