// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
//! Anti-aliased GDI+ surface, rounded card, vector icon, and owner-drawn
//! button rendering for the macOS-aligned Win32 desktop UI.

use windows::Win32::Foundation::{COLORREF, RECT};
use windows::Win32::Graphics::Gdi::{
    DT_CENTER, DT_END_ELLIPSIS, DT_SINGLELINE, DT_VCENTER, DrawTextW, HDC, HFONT, SelectObject,
    SetBkMode, SetTextColor, TRANSPARENT,
};
use windows::Win32::Graphics::GdiPlus::{
    DashStyleDash, FillModeAlternate, GdipAddPathArc, GdipClosePathFigure, GdipCreateFromHDC,
    GdipCreatePath, GdipCreatePen1, GdipCreateSolidFill, GdipDeleteBrush, GdipDeleteGraphics,
    GdipDeletePath, GdipDeletePen, GdipDrawArc, GdipDrawEllipse, GdipDrawLine, GdipDrawPath,
    GdipFillEllipse, GdipFillPath, GdipFillRectangle, GdipSetPenDashStyle, GdipSetSmoothingMode,
    GpBrush, GpGraphics, GpPath, GpPen, GpSolidFill, SmoothingModeAntiAlias, UnitPixel,
};

// Surface and semantic palette (GDI+ ARGB bytes: alpha, red, green, blue).
/// Window canvas (`#F5F5F7`).
pub const ARGB_CANVAS: u32 = 0xFF_F5_F5_F7;
/// Elevated white card surface (`#FFFFFF`).
pub const ARGB_CARD: u32 = 0xFF_FF_FF_FF;
/// Subtle card border (`#D8D8DF`).
pub const ARGB_BORDER: u32 = 0xFF_D8_D8_DF;
/// Drag-and-drop dashed border (`#C7C7D1`).
pub const ARGB_DROP_BORDER: u32 = 0xFF_C7_C7_D1;
/// Primary accent blue (`#007AFF`).
pub const ARGB_ACCENT: u32 = 0xFF_00_7A_FF;
/// Pressed accent fill (`#0062CC`).
pub const ARGB_ACCENT_PRESSED: u32 = 0xFF_00_62_CC;
/// Disabled accent fill (`#A8CEF9`).
pub const ARGB_ACCENT_DISABLED: u32 = 0xFF_A8_CE_F9;
/// Subtle secondary button pressed fill (`#ECECF1`).
pub const ARGB_SECONDARY_PRESSED: u32 = 0xFF_EC_EC_F1;
/// Segmented track fill (`#E8E8ED`).
pub const ARGB_SEGMENT_TRACK: u32 = 0xFF_E8_E8_ED;
/// Primary ink (`#1D1D1F`).
pub const ARGB_INK: u32 = 0xFF_1D_1D_1F;
/// Secondary muted ink (`#6E6E73`).
pub const ARGB_MUTED: u32 = 0xFF_6E_6E_73;
/// Disabled ink (`#AEAEB2`).
pub const ARGB_DISABLED: u32 = 0xFF_AE_AE_B2;
/// Success green (`#168447`).
pub const ARGB_SUCCESS: u32 = 0xFF_16_84_47;
/// Critical red (`#C42B1C`) — errors only.
pub const ARGB_ERROR: u32 = 0xFF_C4_2B_1C;
/// Subtle horizontal divider (`#E5E5EA`).
pub const ARGB_DIVIDER: u32 = 0xFF_E5_E5_EA;
/// Transparent fill (no fill drawn).
pub const ARGB_NONE: u32 = 0;

// Matching Win32 COLORREF values (blue, green, red byte order).
/// Window canvas (`#F5F5F7`).
pub const RGB_CANVAS: u32 = 0x00F7_F5F5;
/// Card white (`#FFFFFF`).
pub const RGB_CARD: u32 = 0x00FF_FFFF;
/// Primary ink (`#1D1D1F`).
pub const RGB_INK: u32 = 0x001F_1D1D;
/// Secondary text (`#6E6E73`).
pub const RGB_MUTED: u32 = 0x0073_6E6E;
/// Tertiary text (`#8E8E93`).
pub const RGB_TERTIARY: u32 = 0x0093_8E8E;
/// Disabled text (`#AEAEB2`).
pub const RGB_DISABLED: u32 = 0x00B2_AEAE;
/// White text (`#FFFFFF`).
pub const RGB_WHITE: u32 = 0x00FF_FFFF;
/// Success green (`#168447`).
pub const RGB_SUCCESS: u32 = 0x0047_8416;
/// Caution orange (`#D97706`).
pub const RGB_WARNING: u32 = 0x0006_77D9;
/// Critical red (`#C42B1C`).
pub const RGB_ERROR: u32 = 0x001C_2BC4;

/// Standard corner radius for cards.
pub const CARD_RADIUS: f32 = 10.0;
/// Standard corner radius for buttons.
pub const BUTTON_RADIUS: f32 = 7.0;
/// Corner radius for segmented tabs.
pub const SEGMENT_RADIUS: f32 = 6.0;
/// Zero coordinate / length in floating-point pixel space.
const ZERO_F32: f32 = 0.0;
/// Standard 1px stroke width.
const STROKE_ONE: f32 = 1.0;
/// Medium stroke width for crisp vector icons.
const STROKE_ICON: f32 = 1.6;
/// Bold stroke width for status badges.
const STROKE_BOLD: f32 = 1.8;
/// Half-pixel inset so 1px strokes align crisply on pixel centers.
const PIXEL_INSET: f32 = 0.5;
/// Double factor for arc diameter and edge reduction.
const TWO: f32 = 2.0;
/// Right-angle sweep for rounded rectangle corners.
const QUARTER_TURN: f32 = 90.0;
/// Top-left corner start angle.
const ANGLE_TOP_LEFT: f32 = 180.0;
/// Top-right corner start angle.
const ANGLE_TOP_RIGHT: f32 = 270.0;
/// Bottom-right corner start angle.
const ANGLE_BOTTOM_RIGHT: f32 = 0.0;
/// Bottom-left corner start angle.
const ANGLE_BOTTOM_LEFT: f32 = 90.0;
/// Half-circle sweep for person shoulder arc.
const HALF_TURN: f32 = 180.0;
/// Eyelid sweep angle.
const EYE_SWEEP: f32 = 140.0;
/// Upper eyelid start angle.
const EYE_TOP_START: f32 = 200.0;
/// Lower eyelid start angle.
const EYE_BOTTOM_START: f32 = 20.0;
/// Horizontal text inset inside owner-drawn buttons.
const BUTTON_TEXT_PAD_X: i32 = 6;

// Key glyph geometry constants.
const KEY_HEAD_D: f32 = 6.5;
const KEY_HEAD_X: f32 = -8.0;
const KEY_HEAD_Y: f32 = -3.25;
const KEY_SHAFT_X1: f32 = -1.5;
const KEY_SHAFT_X2: f32 = 8.0;
const KEY_TOOTH1_X: f32 = 4.5;
const KEY_TOOTH2_X: f32 = 7.5;
const KEY_TOOTH1_Y: f32 = 2.6;
const KEY_TOOTH2_Y: f32 = 3.4;

// Eye glyph geometry constants.
const EYE_W: f32 = 14.0;
const EYE_H: f32 = 9.0;
const EYE_HALF_W: f32 = 7.0;
const EYE_HALF_H: f32 = 4.5;
const EYE_PUPIL_D: f32 = 3.4;
const EYE_PUPIL_HALF: f32 = 1.7;
const EYE_SLASH_DX: f32 = 6.0;
const EYE_SLASH_DY: f32 = 5.0;

// Status glyph geometry constants.
const PERSON_HEAD_D: f32 = 6.0;
const PERSON_HEAD_X: f32 = 3.0;
const PERSON_HEAD_Y: f32 = 7.0;
const PERSON_SHOULDER_W: f32 = 12.0;
const PERSON_SHOULDER_H: f32 = 10.0;
const PERSON_SHOULDER_X: f32 = 6.0;
const PERSON_SHOULDER_Y: f32 = 1.0;
const BUSY_DOT_D: f32 = 3.5;
const BUSY_DOT_HALF: f32 = 1.75;
const BUSY_DOT_STEP: f32 = 5.5;
const BADGE_RING_HALF: f32 = 7.5;
const BADGE_RING_D: f32 = 15.0;
const CHECK_X1: f32 = -3.5;
const CHECK_Y1: f32 = 0.5;
const CHECK_X2: f32 = -1.0;
const CHECK_Y2: f32 = 3.2;
const CHECK_X3: f32 = 4.0;
const CHECK_Y3: f32 = -2.8;
const EXCL_STEM_TOP: f32 = -3.8;
const EXCL_STEM_BOTTOM: f32 = 1.2;
const EXCL_DOT_Y: f32 = 3.2;
const EXCL_DOT_SIZE: f32 = 2.0;
const EXCL_DOT_HALF: f32 = 1.0;

/// Visual style of an owner-drawn button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonStyle {
    /// Primary blue action button (`Sign…`, `Change Basic PIN 1`, etc.).
    Accent,
    /// Subtle white bordered button (`Choose…`, `Add…`, `Clear`, `Verify…`, `OK`, `‹ Back`).
    Secondary,
    /// Segmented control tab (`selected` draws raised white pill).
    Segment {
        /// Whether this segment is active.
        selected: bool,
    },
    /// Right-side PIN Codes key button.
    PinKey {
        /// True when a PIN/PUK is at or below the 1-try floor or locked.
        critical: bool,
    },
    /// Secret field eye toggle (`revealed` draws open eye; hidden draws slashed eye).
    Eye {
        /// True while the secret digits are visible.
        revealed: bool,
    },
}

/// Parameters for drawing one owner-drawn button.
#[derive(Debug, Clone, Copy)]
pub struct ButtonDraw<'a> {
    /// Visual style variant.
    pub style: ButtonStyle,
    /// Button caption (empty for icon-only buttons).
    pub label: &'a str,
    /// Text font handle.
    pub font: HFONT,
    /// True while pressed.
    pub pressed: bool,
    /// True while disabled.
    pub disabled: bool,
    /// Surface ARGB color behind the button corners.
    pub parent_bg: u32,
}

/// Vector icon drawn inside the top identity/status card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusGlyph {
    /// No card / idle reader.
    ReaderIdle,
    /// Card present and ready.
    PersonReady,
    /// Operation in progress.
    Busy,
    /// Signed and saved.
    Success,
    /// Error requiring acknowledgement.
    Error,
}

/// Fill and optionally stroke an anti-aliased rounded rectangle.
pub fn draw_rounded_rect(
    hdc: HDC,
    rect: RECT,
    radius: f32,
    fill_argb: u32,
    border_argb: u32,
    dashed: bool,
) {
    let width = rect.right - rect.left;
    let height = rect.bottom - rect.top;
    if width <= 0 || height <= 0 {
        return;
    }
    with_graphics(hdc, |graphics| {
        #[expect(
            clippy::cast_precision_loss,
            reason = "window coordinates are small screen pixel counts"
        )]
        let (x, y, w, h) = (
            rect.left as f32 + PIXEL_INSET,
            rect.top as f32 + PIXEL_INSET,
            width as f32 - STROKE_ONE,
            height as f32 - STROKE_ONE,
        );
        let path = make_rounded_path(x, y, w, h, radius);
        if path.is_null() {
            return;
        }
        if fill_argb != ARGB_NONE {
            with_brush(fill_argb, |brush| {
                let _ = unsafe { GdipFillPath(graphics, brush, path) };
            });
        }
        if border_argb != ARGB_NONE {
            with_pen(border_argb, STROKE_ONE, |pen| {
                if dashed {
                    let _ = unsafe { GdipSetPenDashStyle(pen, DashStyleDash) };
                }
                let _ = unsafe { GdipDrawPath(graphics, pen, path) };
            });
        }
        let _ = unsafe { GdipDeletePath(path) };
    });
}

/// Draw a crisp 1px horizontal divider line inside a card.
pub fn draw_divider(hdc: HDC, left: i32, right: i32, y: i32) {
    if right <= left {
        return;
    }
    with_graphics(hdc, |graphics| {
        with_pen(ARGB_DIVIDER, STROKE_ONE, |pen| {
            #[expect(
                clippy::cast_precision_loss,
                reason = "window coordinates are small screen pixel counts"
            )]
            let (x1, x2, py) = (left as f32, right as f32, y as f32 + PIXEL_INSET);
            let _ = unsafe { GdipDrawLine(graphics, pen, x1, py, x2, py) };
        });
    });
}

/// Draw an owner-drawn button with Apple/macOS-aligned geometry and palette.
pub fn draw_button(hdc: HDC, rect: RECT, spec: ButtonDraw<'_>) {
    draw_flat_fill(hdc, rect, spec.parent_bg);

    match spec.style {
        ButtonStyle::Accent => {
            let fill = if spec.disabled {
                ARGB_ACCENT_DISABLED
            } else if spec.pressed {
                ARGB_ACCENT_PRESSED
            } else {
                ARGB_ACCENT
            };
            draw_rounded_rect(hdc, rect, BUTTON_RADIUS, fill, ARGB_NONE, false);
            draw_centered_text(hdc, rect, spec.label, spec.font, RGB_WHITE);
        }
        ButtonStyle::Secondary => {
            let fill = if spec.pressed && !spec.disabled {
                ARGB_SECONDARY_PRESSED
            } else {
                ARGB_CARD
            };
            let text_rgb = if spec.disabled { RGB_DISABLED } else { RGB_INK };
            draw_rounded_rect(hdc, rect, BUTTON_RADIUS, fill, ARGB_BORDER, false);
            draw_centered_text(hdc, rect, spec.label, spec.font, text_rgb);
        }
        ButtonStyle::Segment { selected } => {
            if selected {
                draw_rounded_rect(hdc, rect, SEGMENT_RADIUS, ARGB_CARD, ARGB_BORDER, false);
            } else if spec.pressed && !spec.disabled {
                draw_rounded_rect(
                    hdc,
                    rect,
                    SEGMENT_RADIUS,
                    ARGB_SECONDARY_PRESSED,
                    ARGB_NONE,
                    false,
                );
            }
            let text_rgb = if spec.disabled {
                RGB_DISABLED
            } else if selected {
                RGB_INK
            } else {
                RGB_MUTED
            };
            draw_centered_text(hdc, rect, spec.label, spec.font, text_rgb);
        }
        ButtonStyle::PinKey { critical } => {
            let fill = if spec.pressed && !spec.disabled {
                ARGB_SECONDARY_PRESSED
            } else {
                ARGB_CARD
            };
            draw_rounded_rect(hdc, rect, CARD_RADIUS, fill, ARGB_BORDER, false);
            let stroke = if spec.disabled {
                ARGB_DISABLED
            } else if critical {
                ARGB_ERROR
            } else {
                ARGB_INK
            };
            draw_key_glyph(hdc, rect, stroke);
        }
        ButtonStyle::Eye { revealed } => {
            let fill = if spec.pressed && !spec.disabled {
                ARGB_SECONDARY_PRESSED
            } else {
                ARGB_CARD
            };
            draw_rounded_rect(hdc, rect, SEGMENT_RADIUS, fill, ARGB_NONE, false);
            let stroke = if spec.disabled {
                ARGB_DISABLED
            } else if revealed {
                ARGB_ACCENT
            } else {
                ARGB_MUTED
            };
            draw_eye_glyph(hdc, rect, stroke, revealed);
        }
    }
}

/// Draw the small vector icon on the left side of the top status/identity card.
pub fn draw_status_glyph(hdc: HDC, rect: RECT, glyph: StatusGlyph) {
    with_graphics(hdc, |graphics| {
        #[expect(
            clippy::cast_precision_loss,
            reason = "window coordinates are small screen pixel counts"
        )]
        let (cx, cy) = (
            f32::midpoint(rect.left as f32, rect.right as f32),
            f32::midpoint(rect.top as f32, rect.bottom as f32),
        );
        match glyph {
            StatusGlyph::ReaderIdle => draw_person_glyph(graphics, cx, cy, ARGB_MUTED),
            StatusGlyph::PersonReady => draw_person_glyph(graphics, cx, cy, ARGB_INK),
            StatusGlyph::Busy => draw_busy_glyph(graphics, cx, cy),
            StatusGlyph::Success => draw_success_glyph(graphics, cx, cy),
            StatusGlyph::Error => draw_error_glyph(graphics, cx, cy),
        }
    });
}

fn draw_person_glyph(graphics: *mut GpGraphics, cx: f32, cy: f32, color: u32) {
    with_pen(color, STROKE_ICON, |pen| {
        let _ = unsafe {
            GdipDrawEllipse(
                graphics,
                pen,
                cx - PERSON_HEAD_X,
                cy - PERSON_HEAD_Y,
                PERSON_HEAD_D,
                PERSON_HEAD_D,
            )
        };
        let _ = unsafe {
            GdipDrawArc(
                graphics,
                pen,
                cx - PERSON_SHOULDER_X,
                cy + PERSON_SHOULDER_Y,
                PERSON_SHOULDER_W,
                PERSON_SHOULDER_H,
                ANGLE_TOP_LEFT,
                HALF_TURN,
            )
        };
    });
}

fn draw_busy_glyph(graphics: *mut GpGraphics, cx: f32, cy: f32) {
    with_brush(ARGB_ACCENT, |brush| {
        for offset in [-BUSY_DOT_STEP, ZERO_F32, BUSY_DOT_STEP] {
            let _ = unsafe {
                GdipFillEllipse(
                    graphics,
                    brush,
                    cx + offset - BUSY_DOT_HALF,
                    cy - BUSY_DOT_HALF,
                    BUSY_DOT_D,
                    BUSY_DOT_D,
                )
            };
        }
    });
}

fn draw_success_glyph(graphics: *mut GpGraphics, cx: f32, cy: f32) {
    with_pen(ARGB_SUCCESS, STROKE_BOLD, |pen| {
        let _ = unsafe {
            GdipDrawEllipse(
                graphics,
                pen,
                cx - BADGE_RING_HALF,
                cy - BADGE_RING_HALF,
                BADGE_RING_D,
                BADGE_RING_D,
            )
        };
        let _ = unsafe {
            GdipDrawLine(
                graphics,
                pen,
                cx + CHECK_X1,
                cy + CHECK_Y1,
                cx + CHECK_X2,
                cy + CHECK_Y2,
            )
        };
        let _ = unsafe {
            GdipDrawLine(
                graphics,
                pen,
                cx + CHECK_X2,
                cy + CHECK_Y2,
                cx + CHECK_X3,
                cy + CHECK_Y3,
            )
        };
    });
}

fn draw_error_glyph(graphics: *mut GpGraphics, cx: f32, cy: f32) {
    with_pen(ARGB_ERROR, STROKE_BOLD, |pen| {
        let _ = unsafe {
            GdipDrawEllipse(
                graphics,
                pen,
                cx - BADGE_RING_HALF,
                cy - BADGE_RING_HALF,
                BADGE_RING_D,
                BADGE_RING_D,
            )
        };
        let _ = unsafe {
            GdipDrawLine(
                graphics,
                pen,
                cx,
                cy + EXCL_STEM_TOP,
                cx,
                cy + EXCL_STEM_BOTTOM,
            )
        };
    });
    with_brush(ARGB_ERROR, |brush| {
        let _ = unsafe {
            GdipFillEllipse(
                graphics,
                brush,
                cx - EXCL_DOT_HALF,
                cy + EXCL_DOT_Y,
                EXCL_DOT_SIZE,
                EXCL_DOT_SIZE,
            )
        };
    });
}

fn draw_key_glyph(hdc: HDC, rect: RECT, color: u32) {
    with_graphics(hdc, |graphics| {
        #[expect(
            clippy::cast_precision_loss,
            reason = "window coordinates are small screen pixel counts"
        )]
        let (cx, cy) = (
            f32::midpoint(rect.left as f32, rect.right as f32),
            f32::midpoint(rect.top as f32, rect.bottom as f32),
        );
        with_pen(color, STROKE_ICON, |pen| {
            let _ = unsafe {
                GdipDrawEllipse(
                    graphics,
                    pen,
                    cx + KEY_HEAD_X,
                    cy + KEY_HEAD_Y,
                    KEY_HEAD_D,
                    KEY_HEAD_D,
                )
            };
            let _ = unsafe {
                GdipDrawLine(graphics, pen, cx + KEY_SHAFT_X1, cy, cx + KEY_SHAFT_X2, cy)
            };
            let _ = unsafe {
                GdipDrawLine(
                    graphics,
                    pen,
                    cx + KEY_TOOTH1_X,
                    cy,
                    cx + KEY_TOOTH1_X,
                    cy + KEY_TOOTH1_Y,
                )
            };
            let _ = unsafe {
                GdipDrawLine(
                    graphics,
                    pen,
                    cx + KEY_TOOTH2_X,
                    cy,
                    cx + KEY_TOOTH2_X,
                    cy + KEY_TOOTH2_Y,
                )
            };
        });
    });
}

fn draw_eye_glyph(hdc: HDC, rect: RECT, color: u32, revealed: bool) {
    with_graphics(hdc, |graphics| {
        #[expect(
            clippy::cast_precision_loss,
            reason = "window coordinates are small screen pixel counts"
        )]
        let (cx, cy) = (
            f32::midpoint(rect.left as f32, rect.right as f32),
            f32::midpoint(rect.top as f32, rect.bottom as f32),
        );
        with_pen(color, STROKE_ICON, |pen| {
            let _ = unsafe {
                GdipDrawArc(
                    graphics,
                    pen,
                    cx - EYE_HALF_W,
                    cy - EYE_HALF_H,
                    EYE_W,
                    EYE_H,
                    EYE_TOP_START,
                    EYE_SWEEP,
                )
            };
            let _ = unsafe {
                GdipDrawArc(
                    graphics,
                    pen,
                    cx - EYE_HALF_W,
                    cy - EYE_HALF_H,
                    EYE_W,
                    EYE_H,
                    EYE_BOTTOM_START,
                    EYE_SWEEP,
                )
            };
            if revealed {
                with_brush(color, |brush| {
                    let _ = unsafe {
                        GdipFillEllipse(
                            graphics,
                            brush,
                            cx - EYE_PUPIL_HALF,
                            cy - EYE_PUPIL_HALF,
                            EYE_PUPIL_D,
                            EYE_PUPIL_D,
                        )
                    };
                });
            } else {
                let _ = unsafe {
                    GdipDrawLine(
                        graphics,
                        pen,
                        cx - EYE_SLASH_DX,
                        cy + EYE_SLASH_DY,
                        cx + EYE_SLASH_DX,
                        cy - EYE_SLASH_DY,
                    )
                };
            }
        });
    });
}

fn draw_flat_fill(hdc: HDC, rect: RECT, fill_argb: u32) {
    let width = rect.right - rect.left;
    let height = rect.bottom - rect.top;
    if width <= 0 || height <= 0 {
        return;
    }
    with_graphics(hdc, |graphics| {
        #[expect(
            clippy::cast_precision_loss,
            reason = "window coordinates are small screen pixel counts"
        )]
        let (x, y, w, h) = (
            rect.left as f32,
            rect.top as f32,
            width as f32,
            height as f32,
        );
        with_brush(fill_argb, |brush| {
            let _ = unsafe { GdipFillRectangle(graphics, brush, x, y, w, h) };
        });
    });
}

fn draw_centered_text(hdc: HDC, rect: RECT, label: &str, font: HFONT, text_rgb: u32) {
    let mut wide: Vec<u16> = label.encode_utf16().collect();
    let mut text_rect = RECT {
        left: rect.left + BUTTON_TEXT_PAD_X,
        top: rect.top,
        right: rect.right - BUTTON_TEXT_PAD_X,
        bottom: rect.bottom,
    };
    unsafe {
        let old_font = SelectObject(hdc, font.into());
        let _ = SetBkMode(hdc, TRANSPARENT);
        let _ = SetTextColor(hdc, COLORREF(text_rgb));
        let _ = DrawTextW(
            hdc,
            &mut wide,
            &raw mut text_rect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        let _ = SelectObject(hdc, old_font);
    }
}

fn make_rounded_path(left: f32, top: f32, width: f32, height: f32, radius: f32) -> *mut GpPath {
    let mut path: *mut GpPath = std::ptr::null_mut();
    if unsafe { GdipCreatePath(FillModeAlternate, &raw mut path) }.0 != 0 || path.is_null() {
        return std::ptr::null_mut();
    }
    let max_radius = (width / TWO).min(height / TWO);
    let clamped_r = radius.min(max_radius).max(ZERO_F32);
    let diameter = clamped_r * TWO;
    if diameter <= ZERO_F32 {
        let _ = unsafe {
            GdipAddPathArc(
                path,
                left,
                top,
                width,
                height,
                ANGLE_BOTTOM_RIGHT,
                QUARTER_TURN,
            )
        };
    } else {
        let _ = unsafe {
            GdipAddPathArc(
                path,
                left,
                top,
                diameter,
                diameter,
                ANGLE_TOP_LEFT,
                QUARTER_TURN,
            )
        };
        let _ = unsafe {
            GdipAddPathArc(
                path,
                left + width - diameter,
                top,
                diameter,
                diameter,
                ANGLE_TOP_RIGHT,
                QUARTER_TURN,
            )
        };
        let _ = unsafe {
            GdipAddPathArc(
                path,
                left + width - diameter,
                top + height - diameter,
                diameter,
                diameter,
                ANGLE_BOTTOM_RIGHT,
                QUARTER_TURN,
            )
        };
        let _ = unsafe {
            GdipAddPathArc(
                path,
                left,
                top + height - diameter,
                diameter,
                diameter,
                ANGLE_BOTTOM_LEFT,
                QUARTER_TURN,
            )
        };
        let _ = unsafe { GdipClosePathFigure(path) };
    }
    path
}

fn with_graphics<F: FnOnce(*mut GpGraphics)>(hdc: HDC, draw: F) {
    let mut graphics: *mut GpGraphics = std::ptr::null_mut();
    if unsafe { GdipCreateFromHDC(hdc, &raw mut graphics) }.0 != 0 || graphics.is_null() {
        return;
    }
    let _ = unsafe { GdipSetSmoothingMode(graphics, SmoothingModeAntiAlias) };
    draw(graphics);
    let _ = unsafe { GdipDeleteGraphics(graphics) };
}

fn with_pen<F: FnOnce(*mut GpPen)>(argb: u32, width: f32, draw: F) {
    let mut pen: *mut GpPen = std::ptr::null_mut();
    if unsafe { GdipCreatePen1(argb, width, UnitPixel, &raw mut pen) }.0 == 0 && !pen.is_null() {
        draw(pen);
        let _ = unsafe { GdipDeletePen(pen) };
    }
}

fn with_brush<F: FnOnce(*mut GpBrush)>(argb: u32, draw: F) {
    let mut brush: *mut GpSolidFill = std::ptr::null_mut();
    if unsafe { GdipCreateSolidFill(argb, &raw mut brush) }.0 == 0 && !brush.is_null() {
        draw(brush.cast::<GpBrush>());
        let _ = unsafe { GdipDeleteBrush(brush.cast::<GpBrush>()) };
    }
}
