// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
//! Native Win32 desktop UI aligned with the macOS `RefineID` design:
//! one compact window with rounded cards, drag-and-drop document signing
//! and verification, and an inline PIN Codes / activation view.

use crate::paint::{
    ARGB_BORDER, ARGB_CANVAS, ARGB_CARD, ARGB_DROP_BORDER, ARGB_NONE, ARGB_SEGMENT_TRACK,
    BUTTON_RADIUS, ButtonDraw, ButtonStyle, CARD_RADIUS, RGB_CANVAS, RGB_CARD, RGB_ERROR, RGB_INK,
    RGB_MUTED, RGB_SUCCESS, RGB_TERTIARY, RGB_WARNING, StatusGlyph, draw_button, draw_divider,
    draw_rounded_rect, draw_status_glyph,
};
use crate::{card, identity, pin, version};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Globalization::GetUserDefaultUILanguage;
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontIndirectW, CreateFontW, CreateSolidBrush, DEFAULT_CHARSET,
    DEFAULT_QUALITY, DeleteObject, EndPaint, FONT_CLIP_PRECISION, FONT_OUTPUT_PRECISION, FillRect,
    HBRUSH, HDC, HFONT, InvalidateRect, PAINTSTRUCT, SetBkColor, SetTextColor,
};
use windows::Win32::Graphics::GdiPlus::{GdiplusShutdown, GdiplusStartup, GdiplusStartupInput};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_ALLOWMULTISELECT, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST,
    OPENFILENAMEW,
};
use windows::Win32::UI::Controls::{
    DRAWITEMSTRUCT, EM_SETPASSWORDCHAR, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX,
    InitCommonControlsEx, ODS_DISABLED, ODS_SELECTED,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows::Win32::UI::Shell::{
    DefSubclassProc, DragAcceptFiles, DragFinish, DragQueryFileW, HDROP, RemoveWindowSubclass,
    SetWindowSubclass,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BN_CLICKED, BS_OWNERDRAW, CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL,
    CBN_SELCHANGE, CBS_DROPDOWNLIST, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE, ES_PASSWORD, ES_READONLY,
    GetClientRect, GetMessageW, HICON, HMENU, IDC_ARROW, IsWindow, LoadCursorW, MINMAXINFO, MSG,
    MoveWindow, NONCLIENTMETRICSW, PostQuitMessage, RegisterClassW, SPI_GETNONCLIENTMETRICS,
    SW_HIDE, SW_SHOW, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SendMessageW, SetTimer, ShowWindow,
    SystemParametersInfoW, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_COMMAND, WM_COPY,
    WM_CREATE, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_CUT, WM_DESTROY, WM_DRAWITEM, WM_DROPFILES,
    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_GETTEXT, WM_GETTEXTLENGTH, WM_NCDESTROY, WM_PAINT,
    WM_SETFONT, WM_SETTEXT, WM_SIZE, WM_TIMER, WNDCLASS_STYLES, WNDCLASSW, WS_BORDER, WS_CHILD,
    WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

use refineid_auth::{CardPinLengths, PinReferenceScheme};
use refineid_card_manager_core::card_pin::PIN2_CHANGE_NOTICE;
use refineid_doc_sign::document::Format;
use refineid_doc_sign::pades::StampLanguage;
use refineid_doc_sign::pin::PinBytes;
use refineid_doc_sign::service::SignReport;
use refineid_pkcs15::TokenSerial;
use refineid_windows_doc_sign::phone::{SigningSource, current_source};
use refineid_windows_doc_sign::sign::{
    DocumentSignError, DocumentSignRequest, ReaderSignError, sign,
};
use refineid_windows_doc_sign::verify::{render, verify_file};

// Timers and cadence.
const TIMER_POLL: usize = 1;
const POLL_INTERVAL_MS: u32 = 250;
const READER_SCAN_TICKS: u32 = 6;
const SAVED_BANNER_TICKS: u32 = 20;

// Window geometry and spacing constants.
const INITIAL_WINDOW_W: i32 = 480;
const INITIAL_WINDOW_H: i32 = 580;
const MIN_WINDOW_W: i32 = 420;
const MIN_WINDOW_H: i32 = 520;
const SECRET_EDIT_SUBCLASS_ID: usize = 1;
const OUTER_PAD: i32 = 20;
const SECTION_GAP: i32 = 10;
const INNER_PAD: i32 = 12;
const CARD_PAD_X: i32 = 14;
const CARD_PAD_Y: i32 = 10;
const TOP_ROW_H: i32 = 46;
const TOP_ROW_GAP: i32 = 6;
const GLYPH_SIZE: i32 = 22;
const GLYPH_GAP: i32 = 10;
const READER_COMBO_W: i32 = 150;
const READER_COMBO_H: i32 = 26;
const READER_COMBO_DROP_H: i32 = 160;
const OK_BTN_W: i32 = 56;
const OK_BTN_H: i32 = 28;
const NOTICE_CARD_H: i32 = 42;
const DROP_EMPTY_H: i32 = 128;
const DROP_PILE_MIN_H: i32 = 120;
const DROP_PILE_MAX_H: i32 = 180;
const DROP_INNER_INSET: i32 = 10;
const DROP_PROMPT_H: i32 = 22;
const DROP_BTN_W: i32 = 96;
const DROP_BTN_H: i32 = 30;
const PILE_ACTION_BTN_W: i32 = 76;
const PILE_ACTION_BTN_H: i32 = 28;
const PILE_BTN_GAP: i32 = 8;
const PILE_FOOTER_H: i32 = 40;
const SIGN_CFG_BASE_H: i32 = 68;
const SIGN_CFG_FORMAT_EXTRA_H: i32 = 40;
const SEGMENT_TRACK_H: i32 = 30;
const SEGMENT_INSET: i32 = 3;
const SEGMENT_GAP: i32 = 4;
const FIELD_LABEL_H: i32 = 18;
const FIELD_INPUT_H: i32 = 26;
const FIELD_ROW_STEP: i32 = 52;
const EYE_BTN_W: i32 = 28;
const EYE_BTN_GAP: i32 = 6;
const ACTION_BAR_H: i32 = 34;
const ACTION_BTN_W: i32 = 104;
const ACTION_BTN_GAP: i32 = 10;
const VERIFY_CARD_H: i32 = 150;
const VERIFY_DONE_W: i32 = 72;
const VERIFY_DONE_H: i32 = 26;
const FOOTER_H: i32 = 18;
const PIN_HEADER_H: i32 = 34;
const BACK_BTN_W: i32 = 76;
const BACK_BTN_H: i32 = 30;
const PIN_RECOVERY_H: i32 = 44;
const PIN_SUBMIT_W: i32 = 180;
const PIN_SUBMIT_H: i32 = 32;
const PIN_RESULT_H: i32 = 34;
const PIN_ATTEMPTS_H: i32 = 20;
const HALF_DIVISOR: i32 = 2;

// Font metrics and Win32 message bit constants.
const FONT_BODY_HEIGHT: i32 = -13;
const FONT_TITLE_HEIGHT: i32 = -15;
const FONT_CAPTION_HEIGHT: i32 = -11;
const FONT_WEIGHT_REGULAR: i32 = 400;
const FONT_WEIGHT_SEMIBOLD: i32 = 600;
const HIWORD_SHIFT: usize = 16;
const BULLET_PASSWORD_CHAR: usize = 0x2022;
const OPEN_FILE_BUFFER_LEN: usize = 8192;
const OPEN_FILE_FILTER: &str = "All files (*.*)\0*.*\0PDF documents (*.pdf)\0*.pdf\0ASiC-E containers (*.asice;*.bdoc)\0*.asice;*.bdoc\0";
const QUERY_DROP_COUNT_SENTINEL: u32 = u32::MAX;
const PIN_FIELD_SLOTS: usize = 5;
const PIN_TAB_SLOTS: usize = 4;
const PIN_MODE_CHANGE_PIN1: usize = 0;
const PIN_MODE_CHANGE_PIN2: usize = 1;
const PIN_MODE_RESET_PIN1: usize = 2;
const PIN_MODE_RESET_PIN2: usize = 3;
const PIN_MODE_ACTIVATE: usize = 4;
const PRIMARY_LANG_MASK: u16 = 0x03FF;
const LANG_FINNISH: u16 = 0x0B;
const LANG_SWEDISH: u16 = 0x1D;
const LANG_ESTONIAN: u16 = 0x25;
const SS_CENTER_STYLE: u32 = 0x0001;
const SS_CENTERIMAGE_STYLE: u32 = 0x0200;
const SS_NOTIFY_STYLE: u32 = 0x0100;

// Control IDs.
const IDC_STATUS_TEXT: u16 = 101;
const IDC_READER_COMBO: u16 = 102;
const IDC_STATUS_OK: u16 = 103;
const IDC_PIN_CODES_BTN: u16 = 104;
const IDC_PIN2_NOTICE: u16 = 105;
const IDC_DROP_PROMPT: u16 = 106;
const IDC_CHOOSE_DOCS: u16 = 107;
const IDC_DOC_LIST: u16 = 108;
const IDC_ADD_DOCS: u16 = 109;
const IDC_CLEAR_DOCS: u16 = 110;
const IDC_FMT_PDF: u16 = 111;
const IDC_FMT_ASICE: u16 = 112;
const IDC_SIGN_PIN_LABEL: u16 = 113;
const IDC_SIGN_PIN_EDIT: u16 = 114;
const IDC_SIGN_PIN_EYE: u16 = 115;
const IDC_VERIFY_BTN: u16 = 116;
const IDC_SIGN_BTN: u16 = 117;
const IDC_VERIFY_TEXT: u16 = 118;
const IDC_VERIFY_DONE: u16 = 119;
const IDC_FOOTER_VERSION: u16 = 120;

const IDC_PIN_BACK: u16 = 201;
const IDC_PIN_TITLE: u16 = 202;
const IDC_PIN_NOTICE: u16 = 203;
const IDC_PIN_TAB_BASE: u16 = 210;
const IDC_PIN_LABEL_BASE: u16 = 220;
const IDC_PIN_EDIT_BASE: u16 = 230;
const IDC_PIN_EYE_BASE: u16 = 240;
const IDC_PIN_SUBMIT: u16 = 250;
const IDC_PIN_RESULT: u16 = 251;
const IDC_PIN_ATTEMPTS: u16 = 252;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Main,
    PinCodes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignChoice {
    Pdf,
    AsicE,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivationRole {
    Normal,
    CitizenActivation,
    OrganizationActivation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretVisibility {
    Hidden,
    Revealed,
}

impl SecretVisibility {
    const fn toggle(self) -> Self {
        match self {
            Self::Hidden => Self::Revealed,
            Self::Revealed => Self::Hidden,
        }
    }

    const fn is_revealed(self) -> bool {
        matches!(self, Self::Revealed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TransientStatus {
    None,
    Busy(String),
    Saved { text: String, ticks_left: u32 },
    Error(String),
}

#[derive(Debug, Clone, Copy, Default)]
struct PaintLayout {
    status_card: RECT,
    status_glyph: RECT,
    notice_card: Option<RECT>,
    drop_card: Option<RECT>,
    drop_inner_dashed: Option<RECT>,
    drop_divider_y: Option<i32>,
    sign_cfg_card: Option<RECT>,
    format_track: Option<RECT>,
    verify_card: Option<RECT>,
    pin_notice_card: Option<RECT>,
    pin_tabs_track: Option<RECT>,
    pin_form_card: Option<RECT>,
}

struct MainControls {
    status_text: HWND,
    reader_combo: HWND,
    status_ok_btn: HWND,
    pin_codes_btn: HWND,
    pin2_notice_text: HWND,
    drop_prompt: HWND,
    choose_docs_btn: HWND,
    doc_list: HWND,
    add_docs_btn: HWND,
    clear_docs_btn: HWND,
    fmt_pdf_btn: HWND,
    fmt_asice_btn: HWND,
    sign_pin_label: HWND,
    sign_pin_edit: HWND,
    sign_pin_eye: HWND,
    verify_btn: HWND,
    sign_btn: HWND,
    verify_text: HWND,
    verify_done_btn: HWND,
    footer_version: HWND,
}

struct PinControls {
    back_btn: HWND,
    title: HWND,
    notice: HWND,
    tab_btns: [HWND; PIN_TAB_SLOTS],
    labels: [HWND; PIN_FIELD_SLOTS],
    edits: [HWND; PIN_FIELD_SLOTS],
    eyes: [HWND; PIN_FIELD_SLOTS],
    submit_btn: HWND,
    result_label: HWND,
    attempts_label: HWND,
}

struct CardState {
    readers: Vec<String>,
    selected_reader: Option<String>,
    holder_name: Option<String>,
    active_serial: Option<String>,
    pin_lengths: Option<CardPinLengths>,
    activation: ActivationRole,
    pin2_requires_change: bool,
    phone_signer_available: bool,
    attention: identity::CardAttention,
    attempts_footer: Option<(String, bool)>,
    auto_opened_for_serial: Option<String>,
}

struct AppState {
    main: HWND,
    gdiplus: usize,
    canvas_brush: HBRUSH,
    card_brush: HBRUSH,
    font_body: HFONT,
    font_semibold: HFONT,
    font_title: HFONT,
    font_caption: HFONT,
    view: ActiveView,
    transient: TransientStatus,
    poll_ticks: u32,
    card_busy: bool,
    card: CardState,
    queued_files: Vec<PathBuf>,
    sign_choice: SignChoice,
    sign_pin_vis: SecretVisibility,
    verify_report: Option<String>,
    pin_mode: usize,
    pin_vis: [SecretVisibility; PIN_FIELD_SLOTS],
    pin_result_text: String,
    pin_result_ok: Option<bool>,
    main_ctls: MainControls,
    pin_ctls: PinControls,
    paint_layout: PaintLayout,
}

thread_local! {
    static STATE: RefCell<Option<AppState>> = const { RefCell::new(None) };
}

enum InboxItem {
    CardInspected(String, Result<Box<identity::IdentityView>, String>),
    PinDone(Result<String, String>),
    SignDone(Vec<PathBuf>, Result<String, String>),
    VerifyDone(Result<String, String>),
}

static INBOX: Mutex<VecDeque<InboxItem>> = Mutex::new(VecDeque::new());

fn inbox_post(item: InboxItem) {
    let mut guard = INBOX
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.push_back(item);
}

fn inbox_take() -> Option<InboxItem> {
    INBOX
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .pop_front()
}

/// Run the desktop GUI or one of its headless diagnostic probes.
pub fn run() {
    identity::remove_photo_leftovers(&std::env::temp_dir());
    if std::env::args().any(|arg| arg == "--smoke") {
        smoke();
        return;
    }
    if std::env::args().any(|arg| arg == "--selftest") {
        smoke_selftest();
        return;
    }
    if std::env::args().any(|arg| arg == "--ui-probe") {
        probe_ui();
        return;
    }
    if create_main_window().is_err() {
        return;
    }
    let mut message = MSG {
        hwnd: HWND(std::ptr::null_mut()),
        message: 0,
        wParam: WPARAM(0),
        lParam: LPARAM(0),
        time: 0,
        pt: POINT { x: 0, y: 0 },
    };
    while unsafe { GetMessageW(&raw mut message, None, 0, 0) }.as_bool() {
        let _ = unsafe { TranslateMessage(&raw const message) };
        unsafe { DispatchMessageW(&raw const message) };
    }
}

fn probe_ui() {
    match create_main_window() {
        Ok(window) => {
            let _ = unsafe { DestroyWindow(window) };
            println!("UI-PROBE-OK");
        }
        Err(error) => println!("UI-PROBE-FAIL\n{error}"),
    }
}

fn create_main_window() -> windows::core::Result<HWND> {
    let class_size = u32::try_from(size_of::<INITCOMMONCONTROLSEX>()).unwrap_or(u32::MAX);
    let classes = INITCOMMONCONTROLSEX {
        dwSize: class_size,
        dwICC: ICC_STANDARD_CLASSES,
    };
    let _ = unsafe { InitCommonControlsEx(&raw const classes) };

    let instance = unsafe { GetModuleHandleW(PCWSTR::null()) }
        .map_or(HINSTANCE(std::ptr::null_mut()), |module| {
            HINSTANCE(module.0)
        });
    register_class(instance, w!("RefineIDWinGui"), Some(wndproc))?;

    let title = HSTRING::from("RefineID");
    unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            w!("RefineIDWinGui"),
            &title,
            WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            INITIAL_WINDOW_W,
            INITIAL_WINDOW_H,
            None,
            None,
            Some(instance),
            None,
        )
    }
}

#[cfg(debug_assertions)]
fn test_can() -> Option<String> {
    std::env::var("REFINEID_TEST_CAN").ok()
}

#[cfg(not(debug_assertions))]
const fn test_can() -> Option<String> {
    None
}

fn smoke() {
    let Some(reader) = identity::first_present_reader() else {
        println!("SMOKE-NO-CARD");
        return;
    };
    let can = test_can().and_then(|value| identity::parse_can(value.into_bytes()).ok());
    let outcome = can.map_or_else(
        || identity::read_identity(&reader),
        |can| identity::read_identity_and_photo(&reader, can),
    );
    match outcome {
        Ok(panel) => println!("SMOKE-OK reader={reader}\n{panel}"),
        Err(error) => println!("SMOKE-READ-FAIL reader={reader}\n{error}"),
    }
}

fn smoke_selftest() {
    let cases: &[(usize, &[&[u8]], bool)] = &[
        (PIN_MODE_CHANGE_PIN1, &[b"1234", b"5678", b"5678"], true),
        (PIN_MODE_CHANGE_PIN1, &[b"1234", b"5678", b"8765"], false),
        (PIN_MODE_CHANGE_PIN1, &[b"12", b"5678", b"5678"], false),
        (PIN_MODE_CHANGE_PIN1, &[b"12ab", b"5678", b"5678"], false),
        (
            PIN_MODE_CHANGE_PIN2,
            &[b"123456", b"654321", b"654321"],
            true,
        ),
        (
            PIN_MODE_CHANGE_PIN2,
            &[b"1234", b"654321", b"654321"],
            false,
        ),
        (PIN_MODE_RESET_PIN1, &[b"12345678", b"1111", b"1111"], true),
        (PIN_MODE_RESET_PIN1, &[b"1234567", b"1111", b"1111"], false),
        (PIN_MODE_RESET_PIN1, &[b"1234", b"1111", b"1111"], false),
        (
            PIN_MODE_RESET_PIN2,
            &[b"12345678", b"222222", b"222222"],
            true,
        ),
        (
            PIN_MODE_ACTIVATE,
            &[b"1234567", b"1111", b"1111", b"222222", b"222222"],
            true,
        ),
        (
            PIN_MODE_ACTIVATE,
            &[b"1234567", b"1111", b"1111", b"222222", b"333333"],
            false,
        ),
        (
            PIN_MODE_ACTIVATE,
            &[b"12345", b"1111", b"1111", b"222222", b"222222"],
            false,
        ),
        (pin::MODES.len(), &[b"1234"], false),
    ];
    let lengths = CardPinLengths::not_listed(PinReferenceScheme::Citizen);
    let estonian_lengths = CardPinLengths::not_listed(PinReferenceScheme::Estonian);
    let estonian_cases: &[(usize, &[&[u8]], bool)] = &[
        (PIN_MODE_CHANGE_PIN2, &[b"12345", b"54321", b"54321"], true),
        (PIN_MODE_CHANGE_PIN2, &[b"1234", b"54321", b"54321"], false),
    ];
    let mut failures = 0usize;
    for (index, (mode, fields, want_ok)) in cases.iter().enumerate() {
        let buffers: Vec<Vec<u8>> = fields.iter().map(|field| field.to_vec()).collect();
        let got_ok = pin::prepare(*mode, buffers, &lengths).is_ok();
        let pass = got_ok == *want_ok;
        if !pass {
            failures += 1;
        }
        println!(
            "SELFTEST case{index} mode={mode} want_ok={want_ok} got_ok={got_ok} {}",
            if pass { "PASS" } else { "FAIL" }
        );
    }
    for (offset, (mode, fields, want_ok)) in estonian_cases.iter().enumerate() {
        let index = cases.len().saturating_add(offset);
        let buffers: Vec<Vec<u8>> = fields.iter().map(|field| field.to_vec()).collect();
        let got_ok = pin::prepare(*mode, buffers, &estonian_lengths).is_ok();
        let pass = got_ok == *want_ok;
        if !pass {
            failures += 1;
        }
        println!(
            "SELFTEST case{index} mode={mode} want_ok={want_ok} got_ok={got_ok} {}",
            if pass { "PASS" } else { "FAIL" }
        );
    }
    println!(
        "{}",
        if failures == 0 {
            "SELFTEST-ALL-PASS"
        } else {
            "SELFTEST-FAILURES"
        }
    );
}

type WindowProc = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT;

fn register_class(
    instance: HINSTANCE,
    name: PCWSTR,
    proc: Option<WindowProc>,
) -> windows::core::Result<()> {
    let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }?;
    let class = WNDCLASSW {
        style: WNDCLASS_STYLES::default(),
        lpfnWndProc: proc,
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: instance,
        hIcon: HICON(std::ptr::null_mut()),
        hCursor: cursor,
        hbrBackground: HBRUSH(std::ptr::null_mut()),
        lpszMenuName: PCWSTR::null(),
        lpszClassName: name,
    };
    let atom = unsafe { RegisterClassW(&raw const class) };
    if atom == 0 {
        return Err(windows::core::Error::from_thread());
    }
    Ok(())
}

unsafe extern "system" fn wndproc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_CREATE => {
            if on_create(hwnd).is_err() {
                return LRESULT(-1);
            }
            LRESULT(0)
        }
        WM_GETMINMAXINFO => {
            if lparam.0 != 0 {
                let info = unsafe { &mut *(lparam.0 as *mut MINMAXINFO) };
                info.ptMinTrackSize.x = MIN_WINDOW_W;
                info.ptMinTrackSize.y = MIN_WINDOW_H;
            }
            LRESULT(0)
        }
        WM_SIZE => {
            relayout();
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            on_paint(hwnd);
            LRESULT(0)
        }
        WM_DRAWITEM => {
            if lparam.0 != 0 {
                let dis = unsafe { &*(lparam.0 as *const DRAWITEMSTRUCT) };
                on_draw_item(dis);
            }
            LRESULT(1)
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => on_ctl_color(message, wparam, lparam),
        WM_DROPFILES => {
            on_drop_files(HDROP(wparam.0 as *mut core::ffi::c_void));
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = u16::try_from(wparam.0 & usize::from(u16::MAX)).unwrap_or(0);
            let code =
                u32::try_from((wparam.0 >> HIWORD_SHIFT) & usize::from(u16::MAX)).unwrap_or(0);
            on_command(id, code);
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == TIMER_POLL {
                on_timer_tick();
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            destroy_resources();
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
}

struct StartupResources {
    gdiplus: usize,
    canvas_brush: HBRUSH,
    card_brush: HBRUSH,
    font_body: HFONT,
    font_semibold: HFONT,
    font_title: HFONT,
    font_caption: HFONT,
    disarmed: bool,
}

impl StartupResources {
    fn acquire() -> Self {
        let mut gdiplus = 0usize;
        let startup = GdiplusStartupInput {
            GdiplusVersion: 1,
            ..GdiplusStartupInput::default()
        };
        let _ =
            unsafe { GdiplusStartup(&raw mut gdiplus, &raw const startup, std::ptr::null_mut()) };
        Self {
            gdiplus,
            canvas_brush: unsafe { CreateSolidBrush(COLORREF(RGB_CANVAS)) },
            card_brush: unsafe { CreateSolidBrush(COLORREF(RGB_CARD)) },
            font_body: ui_font(FONT_BODY_HEIGHT, FONT_WEIGHT_REGULAR),
            font_semibold: ui_font(FONT_BODY_HEIGHT, FONT_WEIGHT_SEMIBOLD),
            font_title: ui_font(FONT_TITLE_HEIGHT, FONT_WEIGHT_SEMIBOLD),
            font_caption: ui_font(FONT_CAPTION_HEIGHT, FONT_WEIGHT_REGULAR),
            disarmed: false,
        }
    }

    const fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for StartupResources {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        release_gdi_handles(
            self.gdiplus,
            self.canvas_brush,
            self.card_brush,
            self.font_body,
            self.font_semibold,
            self.font_title,
            self.font_caption,
        );
    }
}

fn on_create(main: HWND) -> windows::core::Result<()> {
    let mut res = StartupResources::acquire();
    unsafe { DragAcceptFiles(main, true) };

    let main_ctls = create_main_controls(main, res.font_body, res.font_semibold, res.font_caption)?;
    let pin_ctls = create_pin_controls(
        main,
        res.font_body,
        res.font_semibold,
        res.font_title,
        res.font_caption,
    )?;

    res.disarm();
    let state = AppState {
        main,
        gdiplus: res.gdiplus,
        canvas_brush: res.canvas_brush,
        card_brush: res.card_brush,
        font_body: res.font_body,
        font_semibold: res.font_semibold,
        font_title: res.font_title,
        font_caption: res.font_caption,
        view: ActiveView::Main,
        transient: TransientStatus::None,
        poll_ticks: 0,
        card_busy: false,
        card: CardState {
            readers: Vec::new(),
            selected_reader: None,
            holder_name: None,
            active_serial: None,
            pin_lengths: None,
            activation: ActivationRole::Normal,
            pin2_requires_change: false,
            phone_signer_available: false,
            attention: identity::CardAttention::Ready,
            attempts_footer: None,
            auto_opened_for_serial: None,
        },
        queued_files: Vec::new(),
        sign_choice: SignChoice::Pdf,
        sign_pin_vis: SecretVisibility::Hidden,
        verify_report: None,
        pin_mode: PIN_MODE_CHANGE_PIN1,
        pin_vis: [SecretVisibility::Hidden; PIN_FIELD_SLOTS],
        pin_result_text: String::new(),
        pin_result_ok: None,
        main_ctls,
        pin_ctls,
        paint_layout: PaintLayout::default(),
    };

    STATE.with(|cell| {
        *cell.borrow_mut() = Some(state);
    });

    let _ = unsafe { SetTimer(Some(main), TIMER_POLL, POLL_INTERVAL_MS, None) };
    refresh_readers(true);
    sync_and_relayout();
    Ok(())
}

fn create_main_controls(
    main: HWND,
    font_body: HFONT,
    font_semibold: HFONT,
    font_caption: HFONT,
) -> windows::core::Result<MainControls> {
    let multiline_readonly =
        u32::try_from(ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY).unwrap_or(0) | WS_VSCROLL.0;
    Ok(MainControls {
        status_text: make_static(
            main,
            IDC_STATUS_TEXT,
            "Connect a card reader.",
            SS_CENTERIMAGE_STYLE,
            font_semibold,
        )?,
        reader_combo: make_child(
            main,
            w!("COMBOBOX"),
            "",
            u32::try_from(CBS_DROPDOWNLIST).unwrap_or(0) | WS_VSCROLL.0 | WS_TABSTOP.0,
            IDC_READER_COMBO,
            font_body,
        )?,
        status_ok_btn: make_owner_button(main, IDC_STATUS_OK, "OK", font_semibold)?,
        pin_codes_btn: make_owner_button(main, IDC_PIN_CODES_BTN, "", font_body)?,
        pin2_notice_text: make_static(
            main,
            IDC_PIN2_NOTICE,
            PIN2_CHANGE_NOTICE,
            SS_CENTER_STYLE | SS_CENTERIMAGE_STYLE | SS_NOTIFY_STYLE,
            font_body,
        )?,
        drop_prompt: make_static(
            main,
            IDC_DROP_PROMPT,
            "Drop documents here to verify them.",
            SS_CENTER_STYLE | SS_CENTERIMAGE_STYLE,
            font_body,
        )?,
        choose_docs_btn: make_owner_button(main, IDC_CHOOSE_DOCS, "Choose…", font_body)?,
        doc_list: make_child(
            main,
            w!("EDIT"),
            "",
            multiline_readonly,
            IDC_DOC_LIST,
            font_body,
        )?,
        add_docs_btn: make_owner_button(main, IDC_ADD_DOCS, "Add…", font_body)?,
        clear_docs_btn: make_owner_button(main, IDC_CLEAR_DOCS, "Clear", font_body)?,
        fmt_pdf_btn: make_owner_button(main, IDC_FMT_PDF, "PDF", font_body)?,
        fmt_asice_btn: make_owner_button(main, IDC_FMT_ASICE, "ASiC-E", font_body)?,
        sign_pin_label: make_static(main, IDC_SIGN_PIN_LABEL, "Signature PIN 2", 0, font_body)?,
        sign_pin_edit: make_password_edit(main, IDC_SIGN_PIN_EDIT, font_body)?,
        sign_pin_eye: make_owner_button(main, IDC_SIGN_PIN_EYE, "", font_body)?,
        verify_btn: make_owner_button(main, IDC_VERIFY_BTN, "Verify…", font_body)?,
        sign_btn: make_owner_button(main, IDC_SIGN_BTN, "Sign…", font_semibold)?,
        verify_text: make_child(
            main,
            w!("EDIT"),
            "",
            multiline_readonly,
            IDC_VERIFY_TEXT,
            font_body,
        )?,
        verify_done_btn: make_owner_button(main, IDC_VERIFY_DONE, "Done", font_body)?,
        footer_version: make_static(
            main,
            IDC_FOOTER_VERSION,
            &version::build_label(),
            SS_CENTER_STYLE | SS_CENTERIMAGE_STYLE,
            font_caption,
        )?,
    })
}

fn create_pin_controls(
    main: HWND,
    font_body: HFONT,
    font_semibold: HFONT,
    font_title: HFONT,
    font_caption: HFONT,
) -> windows::core::Result<PinControls> {
    let mut tab_btns = [HWND(std::ptr::null_mut()); PIN_TAB_SLOTS];
    for (idx, label) in pin::TAB_LABELS.iter().enumerate() {
        let id = IDC_PIN_TAB_BASE + u16::try_from(idx).unwrap_or(0);
        tab_btns[idx] = make_owner_button(main, id, label, font_body)?;
    }
    let mut labels = [HWND(std::ptr::null_mut()); PIN_FIELD_SLOTS];
    let mut edits = [HWND(std::ptr::null_mut()); PIN_FIELD_SLOTS];
    let mut eyes = [HWND(std::ptr::null_mut()); PIN_FIELD_SLOTS];
    for idx in 0..PIN_FIELD_SLOTS {
        let offset = u16::try_from(idx).unwrap_or(0);
        labels[idx] = make_static(main, IDC_PIN_LABEL_BASE + offset, "", 0, font_body)?;
        edits[idx] = make_password_edit(main, IDC_PIN_EDIT_BASE + offset, font_body)?;
        eyes[idx] = make_owner_button(main, IDC_PIN_EYE_BASE + offset, "", font_body)?;
    }
    Ok(PinControls {
        back_btn: make_owner_button(main, IDC_PIN_BACK, "‹ Back", font_body)?,
        title: make_static(
            main,
            IDC_PIN_TITLE,
            "PIN Codes",
            SS_CENTERIMAGE_STYLE,
            font_title,
        )?,
        notice: make_static(main, IDC_PIN_NOTICE, "", SS_CENTERIMAGE_STYLE, font_body)?,
        tab_btns,
        labels,
        edits,
        eyes,
        submit_btn: make_owner_button(main, IDC_PIN_SUBMIT, pin::MODES[0], font_semibold)?,
        result_label: make_static(main, IDC_PIN_RESULT, "", 0, font_body)?,
        attempts_label: make_static(main, IDC_PIN_ATTEMPTS, "", 0, font_caption)?,
    })
}

fn on_paint(hwnd: HWND) {
    let mut ps = PAINTSTRUCT::default();
    let hdc = unsafe { BeginPaint(hwnd, &raw mut ps) };
    let mut client = RECT::default();
    let _ = unsafe { GetClientRect(hwnd, &raw mut client) };

    let paint_info = STATE.with(|cell| {
        cell.borrow().as_ref().map(|state| {
            (
                state.canvas_brush,
                state.view,
                state.paint_layout,
                current_status_glyph(state),
            )
        })
    });

    if let Some((canvas_brush, view, layout, glyph)) = paint_info {
        let _ = unsafe { FillRect(hdc, &raw const client, canvas_brush) };
        match view {
            ActiveView::Main => paint_main_cards(hdc, layout, glyph),
            ActiveView::PinCodes => paint_pin_cards(hdc, layout),
        }
    }

    let _ = unsafe { EndPaint(hwnd, &raw const ps) };
}

fn paint_main_cards(hdc: HDC, layout: PaintLayout, glyph: StatusGlyph) {
    draw_rounded_rect(
        hdc,
        layout.status_card,
        CARD_RADIUS,
        ARGB_CARD,
        ARGB_BORDER,
        false,
    );
    draw_status_glyph(hdc, layout.status_glyph, glyph);
    if let Some(notice) = layout.notice_card {
        draw_rounded_rect(hdc, notice, CARD_RADIUS, ARGB_CARD, ARGB_BORDER, false);
    }
    if let Some(drop) = layout.drop_card {
        draw_rounded_rect(hdc, drop, CARD_RADIUS, ARGB_CARD, ARGB_BORDER, false);
    }
    if let Some(dashed) = layout.drop_inner_dashed {
        draw_rounded_rect(
            hdc,
            dashed,
            BUTTON_RADIUS,
            ARGB_NONE,
            ARGB_DROP_BORDER,
            true,
        );
    }
    if let (Some(drop), Some(div_y)) = (layout.drop_card, layout.drop_divider_y) {
        draw_divider(hdc, drop.left + INNER_PAD, drop.right - INNER_PAD, div_y);
    }
    if let Some(cfg) = layout.sign_cfg_card {
        draw_rounded_rect(hdc, cfg, CARD_RADIUS, ARGB_CARD, ARGB_BORDER, false);
    }
    if let Some(track) = layout.format_track {
        draw_rounded_rect(
            hdc,
            track,
            BUTTON_RADIUS,
            ARGB_SEGMENT_TRACK,
            ARGB_NONE,
            false,
        );
    }
    if let Some(verify) = layout.verify_card {
        draw_rounded_rect(hdc, verify, CARD_RADIUS, ARGB_CARD, ARGB_BORDER, false);
    }
}

fn paint_pin_cards(hdc: HDC, layout: PaintLayout) {
    if let Some(notice) = layout.pin_notice_card {
        draw_rounded_rect(hdc, notice, CARD_RADIUS, ARGB_CARD, ARGB_BORDER, false);
    }
    if let Some(track) = layout.pin_tabs_track {
        draw_rounded_rect(
            hdc,
            track,
            BUTTON_RADIUS,
            ARGB_SEGMENT_TRACK,
            ARGB_NONE,
            false,
        );
    }
    if let Some(form) = layout.pin_form_card {
        draw_rounded_rect(hdc, form, CARD_RADIUS, ARGB_CARD, ARGB_BORDER, false);
    }
}

const fn current_status_glyph(state: &AppState) -> StatusGlyph {
    match state.transient {
        TransientStatus::Busy(_) => StatusGlyph::Busy,
        TransientStatus::Saved { .. } => StatusGlyph::Success,
        TransientStatus::Error(_) => StatusGlyph::Error,
        TransientStatus::None => {
            if state.card.holder_name.is_some() {
                StatusGlyph::PersonReady
            } else {
                StatusGlyph::ReaderIdle
            }
        }
    }
}

fn on_draw_item(dis: &DRAWITEMSTRUCT) {
    let id = u16::try_from(dis.CtlID).unwrap_or(0);
    let pressed = (dis.itemState.0 & ODS_SELECTED.0) != 0;
    let disabled = (dis.itemState.0 & ODS_DISABLED.0) != 0;
    let label = get_text(dis.hwndItem);

    let spec = STATE.with(|cell| {
        cell.borrow()
            .as_ref()
            .map(|state| button_style_for(state, id))
    });

    if let Some((style, font, parent_bg)) = spec {
        draw_button(
            dis.hDC,
            dis.rcItem,
            ButtonDraw {
                style,
                label: &label,
                font,
                pressed,
                disabled,
                parent_bg,
            },
        );
    }
}

fn button_style_for(state: &AppState, id: u16) -> (ButtonStyle, HFONT, u32) {
    let tab_end = IDC_PIN_TAB_BASE + u16::try_from(PIN_TAB_SLOTS).unwrap_or(0);
    let eye_end = IDC_PIN_EYE_BASE + u16::try_from(PIN_FIELD_SLOTS).unwrap_or(0);
    match id {
        IDC_SIGN_BTN => (ButtonStyle::Accent, state.font_semibold, ARGB_CANVAS),
        IDC_PIN_SUBMIT => (ButtonStyle::Accent, state.font_semibold, ARGB_CARD),
        IDC_STATUS_OK => (ButtonStyle::Secondary, state.font_semibold, ARGB_CARD),
        IDC_CHOOSE_DOCS | IDC_ADD_DOCS | IDC_CLEAR_DOCS | IDC_VERIFY_DONE => {
            (ButtonStyle::Secondary, state.font_body, ARGB_CARD)
        }
        IDC_PIN_CODES_BTN => (
            ButtonStyle::PinKey {
                critical: is_attention_critical(state.card.attention),
            },
            state.font_body,
            ARGB_CANVAS,
        ),
        IDC_FMT_PDF => (
            ButtonStyle::Segment {
                selected: state.sign_choice == SignChoice::Pdf,
            },
            state.font_body,
            ARGB_SEGMENT_TRACK,
        ),
        IDC_FMT_ASICE => (
            ButtonStyle::Segment {
                selected: state.sign_choice == SignChoice::AsicE,
            },
            state.font_body,
            ARGB_SEGMENT_TRACK,
        ),
        IDC_SIGN_PIN_EYE => (
            ButtonStyle::Eye {
                revealed: state.sign_pin_vis.is_revealed(),
            },
            state.font_body,
            ARGB_CARD,
        ),
        _ if (IDC_PIN_TAB_BASE..tab_end).contains(&id) => {
            let idx = usize::from(id - IDC_PIN_TAB_BASE);
            (
                ButtonStyle::Segment {
                    selected: state.pin_mode == idx,
                },
                state.font_body,
                ARGB_SEGMENT_TRACK,
            )
        }
        _ if (IDC_PIN_EYE_BASE..eye_end).contains(&id) => {
            let idx = usize::from(id - IDC_PIN_EYE_BASE);
            (
                ButtonStyle::Eye {
                    revealed: state.pin_vis[idx].is_revealed(),
                },
                state.font_body,
                ARGB_CARD,
            )
        }
        _ => (ButtonStyle::Secondary, state.font_body, ARGB_CANVAS),
    }
}

fn on_ctl_color(message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let hdc = HDC(wparam.0 as *mut core::ffi::c_void);
    let ctl = HWND(lparam.0 as *mut core::ffi::c_void);

    let (fg, bg_rgb, brush) = STATE.with(|cell| {
        let guard = cell.borrow();
        let Some(state) = guard.as_ref() else {
            return (RGB_INK, RGB_CANVAS, HBRUSH(std::ptr::null_mut()));
        };
        resolve_ctl_colors(state, message, ctl)
    });

    unsafe {
        let _ = SetTextColor(hdc, COLORREF(fg));
        let _ = SetBkColor(hdc, COLORREF(bg_rgb));
    }
    LRESULT(brush.0 as isize)
}

fn resolve_ctl_colors(state: &AppState, message: u32, ctl: HWND) -> (u32, u32, HBRUSH) {
    if message == WM_CTLCOLOREDIT {
        return (RGB_INK, RGB_CARD, state.card_brush);
    }
    if ctl == state.main_ctls.footer_version {
        return (RGB_TERTIARY, RGB_CANVAS, state.canvas_brush);
    }
    if ctl == state.pin_ctls.title {
        return (RGB_INK, RGB_CANVAS, state.canvas_brush);
    }
    if ctl == state.pin_ctls.attempts_label {
        let fg = if state
            .card
            .attempts_footer
            .as_ref()
            .is_some_and(|(_, crit)| *crit)
        {
            RGB_ERROR
        } else {
            RGB_MUTED
        };
        return (fg, RGB_CANVAS, state.canvas_brush);
    }
    if ctl == state.main_ctls.status_text {
        let fg = match &state.transient {
            TransientStatus::Error(_) => RGB_ERROR,
            TransientStatus::Saved { .. } => RGB_SUCCESS,
            TransientStatus::Busy(_) => RGB_MUTED,
            TransientStatus::None => {
                if state.card.holder_name.is_some() {
                    RGB_INK
                } else {
                    RGB_MUTED
                }
            }
        };
        return (fg, RGB_CARD, state.card_brush);
    }
    if ctl == state.main_ctls.pin2_notice_text {
        return (RGB_WARNING, RGB_CARD, state.card_brush);
    }
    if ctl == state.main_ctls.drop_prompt {
        return (RGB_MUTED, RGB_CARD, state.card_brush);
    }
    if ctl == state.pin_ctls.notice {
        let fg = if is_attention_critical(state.card.attention) {
            RGB_ERROR
        } else {
            RGB_WARNING
        };
        return (fg, RGB_CARD, state.card_brush);
    }
    if ctl == state.pin_ctls.result_label {
        let fg = match state.pin_result_ok {
            Some(true) => RGB_SUCCESS,
            Some(false) => RGB_ERROR,
            None => RGB_MUTED,
        };
        return (fg, RGB_CARD, state.card_brush);
    }
    (RGB_INK, RGB_CARD, state.card_brush)
}

fn on_command(id: u16, code: u32) {
    if code == CBN_SELCHANGE && id == IDC_READER_COMBO {
        on_reader_selected();
        return;
    }
    if code != BN_CLICKED && id != IDC_PIN2_NOTICE {
        return;
    }
    let tab_end = IDC_PIN_TAB_BASE + u16::try_from(PIN_TAB_SLOTS).unwrap_or(0);
    let eye_end = IDC_PIN_EYE_BASE + u16::try_from(PIN_FIELD_SLOTS).unwrap_or(0);
    match id {
        IDC_STATUS_OK => dismiss_transient(),
        IDC_PIN_CODES_BTN => open_pin_codes(None),
        IDC_PIN2_NOTICE => open_pin_codes(Some(PIN_MODE_CHANGE_PIN2)),
        IDC_CHOOSE_DOCS | IDC_ADD_DOCS => browse_and_add_documents(),
        IDC_CLEAR_DOCS => clear_documents(),
        IDC_FMT_PDF => set_sign_choice(SignChoice::Pdf),
        IDC_FMT_ASICE => set_sign_choice(SignChoice::AsicE),
        IDC_SIGN_PIN_EYE => toggle_sign_pin_eye(),
        IDC_VERIFY_BTN => start_verify_documents(),
        IDC_SIGN_BTN => start_sign_documents(),
        IDC_VERIFY_DONE => dismiss_verify_report(),
        IDC_PIN_BACK => close_pin_codes(),
        IDC_PIN_SUBMIT => start_pin_execute(),
        _ if (IDC_PIN_TAB_BASE..tab_end).contains(&id) => {
            select_pin_mode(usize::from(id - IDC_PIN_TAB_BASE));
        }
        _ if (IDC_PIN_EYE_BASE..eye_end).contains(&id) => {
            toggle_pin_field_eye(usize::from(id - IDC_PIN_EYE_BASE));
        }
        _ => {}
    }
}

fn on_timer_tick() {
    poll_inbox();

    let (scan_now, clear_saved) = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let Some(state) = guard.as_mut() else {
            return (false, false);
        };
        state.poll_ticks = state.poll_ticks.wrapping_add(1);
        let scan_now = !state.card_busy && state.poll_ticks.is_multiple_of(READER_SCAN_TICKS);
        let mut clear_saved = false;
        if let TransientStatus::Saved { ticks_left, .. } = &mut state.transient {
            if *ticks_left <= 1 {
                clear_saved = true;
            } else {
                *ticks_left -= 1;
            }
        }
        if clear_saved {
            state.transient = TransientStatus::None;
        }
        (scan_now, clear_saved)
    });

    if clear_saved {
        sync_and_relayout();
    }
    if scan_now {
        refresh_readers(false);
    }
}

fn poll_inbox() {
    let mut changed = false;
    while let Some(item) = inbox_take() {
        dispatch_inbox(item);
        changed = true;
    }
    if changed {
        sync_and_relayout();
    }
}

fn dispatch_inbox(item: InboxItem) {
    match item {
        InboxItem::CardInspected(reader, outcome) => handle_card_inspected(&reader, outcome),
        InboxItem::PinDone(outcome) => handle_pin_done(outcome),
        InboxItem::SignDone(signed_files, outcome) => handle_sign_done(&signed_files, outcome),
        InboxItem::VerifyDone(outcome) => handle_verify_done(outcome),
    }
}

fn handle_card_inspected(reader: &str, outcome: Result<Box<identity::IdentityView>, String>) {
    let mut auto_open_mode: Option<usize> = None;
    let mut clear_handles: Option<(HWND, [HWND; PIN_FIELD_SLOTS])> = None;
    STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let Some(state) = guard.as_mut() else {
            return;
        };
        state.card_busy = false;
        if state.card.selected_reader.as_deref() != Some(reader) {
            return;
        }
        if let Ok(view) = outcome {
            let serial = view.serial.clone();
            let serial_changed = state.card.active_serial.as_deref() != Some(serial.as_str());
            if serial_changed {
                state.sign_pin_vis = SecretVisibility::Hidden;
                state.pin_vis = [SecretVisibility::Hidden; PIN_FIELD_SLOTS];
                clear_handles = Some((state.main_ctls.sign_pin_edit, state.pin_ctls.edits));
            }
            let was_activation = state.card.activation != ActivationRole::Normal;
            state.card.holder_name = Some(clean_holder_name(&view.holder));
            state.card.active_serial = Some(serial.clone());
            state.card.pin_lengths = Some(view.lengths);
            state.card.activation = if view.awaiting_activation {
                if view.is_organization {
                    ActivationRole::OrganizationActivation
                } else {
                    ActivationRole::CitizenActivation
                }
            } else {
                ActivationRole::Normal
            };
            state.card.pin2_requires_change = view.pin2_requires_change_before_signing;
            state.card.attention = view.attention;
            state.card.attempts_footer = view.attempts_footer;

            if view.awaiting_activation {
                state.view = ActiveView::PinCodes;
                state.pin_mode = PIN_MODE_ACTIVATE;
            } else {
                if was_activation && state.pin_mode == PIN_MODE_ACTIVATE {
                    state.pin_mode = PIN_MODE_CHANGE_PIN1;
                    state.view = ActiveView::Main;
                }
                if is_attention_critical(view.attention)
                    && state.card.auto_opened_for_serial.as_deref() != Some(serial.as_str())
                {
                    state.card.auto_opened_for_serial = Some(serial);
                    auto_open_mode = Some(match view.attention {
                        identity::CardAttention::ResetPin1 => PIN_MODE_RESET_PIN1,
                        identity::CardAttention::ResetPin2 => PIN_MODE_RESET_PIN2,
                        _ => PIN_MODE_CHANGE_PIN1,
                    });
                }
            }
        } else {
            clear_card_fields(state);
            state.sign_pin_vis = SecretVisibility::Hidden;
            state.pin_vis = [SecretVisibility::Hidden; PIN_FIELD_SLOTS];
            clear_handles = Some((state.main_ctls.sign_pin_edit, state.pin_ctls.edits));
        }
    });
    if let Some((sign_edit, pin_edits)) = clear_handles {
        set_text(sign_edit, "");
        apply_password_mask(sign_edit, false);
        reset_pin_edit_handles(&pin_edits);
    }
    if let Some(mode) = auto_open_mode {
        open_pin_codes(Some(mode));
    }
}

fn handle_pin_done(outcome: Result<String, String>) {
    let reader_to_recheck = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        state.card_busy = false;
        match outcome {
            Ok(msg) => {
                state.pin_result_text = msg;
                state.pin_result_ok = Some(true);
            }
            Err(err) => {
                state.pin_result_text = err;
                state.pin_result_ok = Some(false);
            }
        }
        state.card.selected_reader.clone()
    });
    if let Some(reader) = reader_to_recheck {
        start_card_inspect(reader);
    }
}

fn handle_sign_done(signed_files: &[PathBuf], outcome: Result<String, String>) {
    let post = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        state.card_busy = false;
        match outcome {
            Ok(text) => {
                state.queued_files.retain(|p| !signed_files.contains(p));
                if state.queued_files.is_empty() {
                    state.verify_report = None;
                    state.sign_choice = SignChoice::Pdf;
                }
                state.transient = TransientStatus::Saved {
                    text,
                    ticks_left: SAVED_BANNER_TICKS,
                };
                Some((None, None))
            }
            Err(err) => {
                state.transient = TransientStatus::Error(err);
                Some((
                    Some(state.main_ctls.status_ok_btn),
                    state.card.selected_reader.clone(),
                ))
            }
        }
    });
    if let Some((focus_ok, recheck_reader)) = post {
        if let Some(btn) = focus_ok {
            let _ = unsafe { SetFocus(Some(btn)) };
        }
        if let Some(reader) = recheck_reader {
            start_card_inspect(reader);
        }
    }
}

fn handle_verify_done(outcome: Result<String, String>) {
    STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let Some(state) = guard.as_mut() else {
            return;
        };
        state.card_busy = false;
        match outcome {
            Ok(report) => {
                state.transient = TransientStatus::None;
                state.verify_report = Some(report);
            }
            Err(err) => {
                state.transient = TransientStatus::Error(err);
            }
        }
    });
}

fn clear_card_fields(state: &mut AppState) {
    state.card.holder_name = None;
    state.card.active_serial = None;
    state.card.pin_lengths = None;
    state.card.activation = ActivationRole::Normal;
    state.card.pin2_requires_change = false;
    state.card.attention = identity::CardAttention::Ready;
    state.card.attempts_footer = None;
    state.card.auto_opened_for_serial = None;
    if state.view == ActiveView::PinCodes {
        state.view = ActiveView::Main;
    }
}

fn refresh_readers(force: bool) {
    let found = card::list_readers().unwrap_or_default();
    let present = identity::present_readers();
    let phone_available = present.is_empty() && matches!(current_source(), SigningSource::Phone(_));

    let action = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        let list_changed = force || state.card.readers != found;
        if list_changed {
            state.card.readers.clone_from(&found);
        }
        let phone_changed = state.card.phone_signer_available != phone_available;
        state.card.phone_signer_available = phone_available;

        let previous = state.card.selected_reader.clone();
        let next_reader = if let Some(ref cur) = previous
            && found.contains(cur)
        {
            Some(cur.clone())
        } else if let Some(first_present) = present.iter().find(|r| found.contains(r)) {
            Some(first_present.clone())
        } else {
            found.first().cloned()
        };

        let sel_idx = next_reader
            .as_ref()
            .and_then(|r| found.iter().position(|entry| entry == r));
        let reader_changed = previous != next_reader;
        state.card.selected_reader.clone_from(&next_reader);

        let combo = state.main_ctls.reader_combo;
        let card_present_here = next_reader
            .as_ref()
            .is_some_and(|r| present.iter().any(|p| p == r));

        // Always wipe typed PINs whenever the selected reader changes or its card leaves.
        let clear_secrets = if reader_changed || !card_present_here {
            state.sign_pin_vis = SecretVisibility::Hidden;
            state.pin_vis = [SecretVisibility::Hidden; PIN_FIELD_SLOTS];
            Some((state.main_ctls.sign_pin_edit, state.pin_ctls.edits))
        } else {
            None
        };

        if !card_present_here {
            let had_card = state.card.holder_name.is_some() || state.card.active_serial.is_some();
            if had_card || reader_changed {
                clear_card_fields(state);
            }
            return Some((
                combo,
                list_changed,
                sel_idx,
                clear_secrets,
                None,
                had_card || reader_changed || list_changed || phone_changed,
            ));
        }

        if reader_changed {
            clear_card_fields(state);
        }
        let need_inspect =
            !state.card_busy && (force || reader_changed || state.card.holder_name.is_none());
        Some((
            combo,
            list_changed,
            sel_idx,
            clear_secrets,
            need_inspect.then_some(next_reader).flatten(),
            need_inspect || list_changed || phone_changed,
        ))
    });

    let Some((combo, list_changed, sel_idx, clear_secrets, inspect_target, changed)) = action
    else {
        return;
    };
    if list_changed {
        let _ = send(combo, CB_RESETCONTENT, 0, 0);
        for reader in &found {
            combo_add(combo, reader);
        }
    }
    if let Some(idx) = sel_idx {
        let _ = send(combo, CB_SETCURSEL, idx, 0);
    }
    if let Some((pin_edit, pin_edits)) = clear_secrets {
        set_text(pin_edit, "");
        apply_password_mask(pin_edit, false);
        reset_pin_edit_handles(&pin_edits);
    }
    if let Some(reader) = inspect_target {
        start_card_inspect(reader);
    }
    if changed {
        sync_and_relayout();
    }
}

fn on_reader_selected() {
    let combo = STATE.with(|cell| cell.borrow().as_ref().map(|s| s.main_ctls.reader_combo));
    let Some(combo) = combo else {
        return;
    };
    let Ok(idx) = usize::try_from(send(combo, CB_GETCURSEL, 0, 0)) else {
        return;
    };
    let chosen = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        let reader = state.card.readers.get(idx)?.clone();
        if state.card.selected_reader.as_deref() == Some(reader.as_str()) {
            return None;
        }
        state.card.selected_reader = Some(reader.clone());
        state.sign_pin_vis = SecretVisibility::Hidden;
        state.pin_vis = [SecretVisibility::Hidden; PIN_FIELD_SLOTS];
        clear_card_fields(state);
        Some((reader, state.main_ctls.sign_pin_edit, state.pin_ctls.edits))
    });
    if let Some((reader, pin_edit, pin_edits)) = chosen {
        set_text(pin_edit, "");
        apply_password_mask(pin_edit, false);
        reset_pin_edit_handles(&pin_edits);
        start_card_inspect(reader);
        sync_and_relayout();
    }
}

fn start_card_inspect(reader: String) {
    let started = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let Some(state) = guard.as_mut() else {
            return false;
        };
        if state.card_busy {
            return false;
        }
        state.card_busy = true;
        true
    });
    if !started {
        return;
    }
    std::thread::spawn(move || {
        let outcome = identity::read_identity_view(&reader).map(Box::new);
        inbox_post(InboxItem::CardInspected(reader, outcome));
    });
}

fn on_drop_files(hdrop: HDROP) {
    let count = unsafe { DragQueryFileW(hdrop, QUERY_DROP_COUNT_SENTINEL, None) };
    let mut dropped = Vec::new();
    for index in 0..count {
        let len = unsafe { DragQueryFileW(hdrop, index, None) };
        if len == 0 {
            continue;
        }
        let mut buf = vec![0u16; usize::try_from(len).unwrap_or(0).saturating_add(1)];
        let copied = unsafe { DragQueryFileW(hdrop, index, Some(&mut buf)) };
        if copied > 0 {
            let path = PathBuf::from(OsString::from_wide(
                &buf[..usize::try_from(copied).unwrap_or(0)],
            ));
            if path.is_file() {
                dropped.push(path);
            }
        }
    }
    unsafe { DragFinish(hdrop) };
    if !dropped.is_empty() {
        add_documents(dropped);
    }
}

fn browse_and_add_documents() {
    let owner = STATE.with(|cell| cell.borrow().as_ref().map(|state| state.main));
    let Some(owner) = owner else {
        return;
    };
    let mut buffer = vec![0u16; OPEN_FILE_BUFFER_LEN];
    let filter = utf16_nul(OPEN_FILE_FILTER);
    let mut dialog = OPENFILENAMEW {
        lStructSize: u32::try_from(size_of::<OPENFILENAMEW>()).unwrap_or(u32::MAX),
        hwndOwner: owner,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(buffer.as_mut_ptr()),
        nMaxFile: u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_ALLOWMULTISELECT | OFN_EXPLORER,
        ..OPENFILENAMEW::default()
    };
    if !unsafe { GetOpenFileNameW(&raw mut dialog) }.as_bool() {
        return;
    }
    let paths = parse_open_file_buffer(&buffer);
    if !paths.is_empty() {
        add_documents(paths);
    }
}

fn parse_open_file_buffer(buffer: &[u16]) -> Vec<PathBuf> {
    let mut parts: Vec<OsString> = Vec::new();
    let mut start = 0usize;
    while start < buffer.len() {
        let Some(rel_end) = buffer[start..].iter().position(|&ch| ch == 0) else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        parts.push(OsString::from_wide(&buffer[start..start + rel_end]));
        start += rel_end + 1;
    }
    match parts.as_slice() {
        [] => Vec::new(),
        [single] => vec![PathBuf::from(single)],
        [dir, rest @ ..] => {
            let base = Path::new(dir);
            rest.iter().map(|name| base.join(name)).collect()
        }
    }
}

fn add_documents(paths: Vec<PathBuf>) {
    STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let Some(state) = guard.as_mut() else {
            return;
        };
        for path in paths {
            if !state.queued_files.contains(&path) {
                state.queued_files.push(path);
            }
        }
        if matches!(state.transient, TransientStatus::Saved { .. }) {
            state.transient = TransientStatus::None;
        }
        if !can_choose_pades(&state.queued_files) {
            state.sign_choice = SignChoice::AsicE;
        }
    });
    sync_and_relayout();
}

fn clear_documents() {
    let pin_edit = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        state.queued_files.clear();
        state.verify_report = None;
        state.sign_choice = SignChoice::Pdf;
        if matches!(state.transient, TransientStatus::Saved { .. }) {
            state.transient = TransientStatus::None;
        }
        Some(state.main_ctls.sign_pin_edit)
    });
    if let Some(edit) = pin_edit {
        set_text(edit, "");
    }
    sync_and_relayout();
}

fn set_sign_choice(choice: SignChoice) {
    STATE.with(|cell| {
        if let Some(state) = cell.borrow_mut().as_mut() {
            state.sign_choice = choice;
        }
    });
    sync_and_relayout();
}

fn toggle_sign_pin_eye() {
    let target = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        state.sign_pin_vis = state.sign_pin_vis.toggle();
        Some((
            state.main_ctls.sign_pin_edit,
            state.main_ctls.sign_pin_eye,
            state.sign_pin_vis.is_revealed(),
        ))
    });
    if let Some((edit, eye, revealed)) = target {
        apply_password_mask(edit, revealed);
        let _ = unsafe { InvalidateRect(Some(eye), None, false) };
    }
}

fn dismiss_transient() {
    STATE.with(|cell| {
        if let Some(state) = cell.borrow_mut().as_mut() {
            state.transient = TransientStatus::None;
        }
    });
    sync_and_relayout();
}

fn dismiss_verify_report() {
    STATE.with(|cell| {
        if let Some(state) = cell.borrow_mut().as_mut() {
            state.verify_report = None;
        }
    });
    sync_and_relayout();
}

fn open_pin_codes(explicit_mode: Option<usize>) {
    let edits = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        state.view = ActiveView::PinCodes;
        if state.card.activation != ActivationRole::Normal {
            state.pin_mode = PIN_MODE_ACTIVATE;
        } else if let Some(mode) = explicit_mode {
            state.pin_mode = mode;
        } else {
            state.pin_mode = match state.card.attention {
                identity::CardAttention::ChangePin2BeforeSigning => PIN_MODE_CHANGE_PIN2,
                identity::CardAttention::ResetPin1 => PIN_MODE_RESET_PIN1,
                identity::CardAttention::ResetPin2 => PIN_MODE_RESET_PIN2,
                _ => PIN_MODE_CHANGE_PIN1,
            };
        }
        state.pin_result_text.clear();
        state.pin_result_ok = None;
        state.pin_vis = [SecretVisibility::Hidden; PIN_FIELD_SLOTS];
        Some(state.pin_ctls.edits)
    });
    if let Some(edits) = edits {
        reset_pin_edit_handles(&edits);
    }
    sync_and_relayout();
}

fn close_pin_codes() {
    let edits = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        if state.card.activation != ActivationRole::Normal {
            return None;
        }
        state.pin_vis = [SecretVisibility::Hidden; PIN_FIELD_SLOTS];
        state.pin_result_text.clear();
        state.pin_result_ok = None;
        state.view = ActiveView::Main;
        Some(state.pin_ctls.edits)
    });
    if let Some(edits) = edits {
        reset_pin_edit_handles(&edits);
    }
    sync_and_relayout();
}

fn select_pin_mode(mode: usize) {
    let edits = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        if state.card.activation != ActivationRole::Normal || mode >= PIN_TAB_SLOTS {
            return None;
        }
        state.pin_mode = mode;
        state.pin_result_text.clear();
        state.pin_result_ok = None;
        state.pin_vis = [SecretVisibility::Hidden; PIN_FIELD_SLOTS];
        Some(state.pin_ctls.edits)
    });
    if let Some(edits) = edits {
        reset_pin_edit_handles(&edits);
    }
    sync_and_relayout();
}

fn toggle_pin_field_eye(idx: usize) {
    let target = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        if idx >= PIN_FIELD_SLOTS {
            return None;
        }
        state.pin_vis[idx] = state.pin_vis[idx].toggle();
        Some((
            state.pin_ctls.edits[idx],
            state.pin_ctls.eyes[idx],
            state.pin_vis[idx].is_revealed(),
        ))
    });
    if let Some((edit, eye, revealed)) = target {
        apply_password_mask(edit, revealed);
        let _ = unsafe { InvalidateRect(Some(eye), None, false) };
    }
}

fn reset_pin_edit_handles(edits: &[HWND; PIN_FIELD_SLOTS]) {
    for &edit in edits {
        set_text(edit, "");
        apply_password_mask(edit, false);
    }
}

fn start_pin_execute() {
    let snapshot = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        if state.card_busy {
            return None;
        }
        let reader = state.card.selected_reader.clone()?;
        let serial = state.card.active_serial.clone()?;
        let lengths = state.card.pin_lengths?;
        let mode = state.pin_mode;
        let field_count = pin::FIELDS[mode]
            .iter()
            .filter(|label| !label.is_empty())
            .count();
        state.pin_vis = [SecretVisibility::Hidden; PIN_FIELD_SLOTS];
        Some((
            reader,
            serial,
            lengths,
            mode,
            field_count,
            state.pin_ctls.edits,
        ))
    });
    let Some((reader, serial, lengths, mode, field_count, edits)) = snapshot else {
        return;
    };
    let buffers: Vec<Vec<u8>> = edits[..field_count]
        .iter()
        .map(|&edit| edit_secret(edit))
        .collect();
    reset_pin_edit_handles(&edits);

    let job = match pin::prepare(mode, buffers, &lengths) {
        Ok(job) => job,
        Err(error) => {
            STATE.with(|cell| {
                if let Some(state) = cell.borrow_mut().as_mut() {
                    state.pin_result_text = error;
                    state.pin_result_ok = Some(false);
                }
            });
            sync_and_relayout();
            return;
        }
    };
    STATE.with(|cell| {
        if let Some(state) = cell.borrow_mut().as_mut() {
            state.card_busy = true;
            state.pin_result_text = String::from("Working…");
            state.pin_result_ok = None;
        }
    });
    sync_and_relayout();
    std::thread::spawn(move || {
        let outcome = pin::run_job(job, &reader, &serial);
        inbox_post(InboxItem::PinDone(outcome));
    });
}

fn start_sign_documents() {
    let snapshot = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        if state.card_busy
            || matches!(state.transient, TransientStatus::Error(_))
            || state.queued_files.is_empty()
        {
            return None;
        }
        let files = state.queued_files.clone();
        let use_asice = state.sign_choice == SignChoice::AsicE || !can_choose_pades(&files);
        let pin2_blocked = state.card.pin2_requires_change;
        let reader = state.card.selected_reader.clone();
        let serial = state.card.active_serial.clone();
        state.sign_pin_vis = SecretVisibility::Hidden;
        Some((
            files,
            use_asice,
            pin2_blocked,
            reader,
            serial,
            state.main_ctls.sign_pin_edit,
        ))
    });
    let Some((files, use_asice, pin2_blocked, active_reader, active_serial, sign_pin_edit)) =
        snapshot
    else {
        return;
    };
    let mut raw_pin = Zeroizing::new(edit_secret(sign_pin_edit));
    set_text(sign_pin_edit, "");
    apply_password_mask(sign_pin_edit, false);

    let source = current_source();
    if matches!(source, SigningSource::Reader) {
        if pin2_blocked {
            set_transient_error(PIN2_CHANGE_NOTICE.to_owned());
            return;
        }
        if active_serial.as_deref().is_none_or(str::is_empty) {
            set_transient_error(String::from("Reading card status. Try again in a moment."));
            return;
        }
    }

    let pin = match source {
        SigningSource::Reader => match PinBytes::new(std::mem::take(&mut *raw_pin)) {
            Ok(pin) => Some(pin),
            Err(error) => {
                set_transient_error(format!("Signature PIN 2 rejected: {error}"));
                return;
            }
        },
        SigningSource::Phone(_) => None,
    };
    drop(raw_pin);

    let language = user_interface_language();
    STATE.with(|cell| {
        if let Some(state) = cell.borrow_mut().as_mut() {
            state.card_busy = true;
            state.transient = TransientStatus::Busy(String::from("Signing document…"));
        }
    });
    sync_and_relayout();

    std::thread::spawn(move || {
        let signed_files = files.clone();
        let outcome = run_signing_batch(
            source,
            files,
            use_asice,
            language,
            active_reader,
            active_serial,
            pin,
        );
        inbox_post(InboxItem::SignDone(signed_files, outcome));
    });
}

fn run_signing_batch(
    source: SigningSource,
    files: Vec<PathBuf>,
    use_asice: bool,
    language: StampLanguage,
    active_reader: Option<String>,
    active_serial: Option<String>,
    pin: Option<PinBytes>,
) -> Result<String, String> {
    let is_reader = matches!(source, SigningSource::Reader);
    let expected_serial = if is_reader {
        active_serial
            .filter(|serial| !serial.is_empty())
            .map(TokenSerial::new)
    } else {
        None
    };

    let mut iter = files.into_iter();
    let Some(first) = iter.next() else {
        return Err(String::from("No documents queued."));
    };
    let additional: Vec<PathBuf> = if use_asice {
        iter.collect()
    } else {
        Vec::new()
    };
    let format = if use_asice {
        Format::AsicECades
    } else {
        Format::Pades
    };
    let request = DocumentSignRequest {
        input: first,
        additional_inputs: additional,
        format,
        reason: None,
        stamp_language: language,
        reader_filter: if is_reader { active_reader } else { None },
        can: None,
        expected_serial,
    };
    let report = sign(source, request, pin).map_err(|error| render_sign_error(&error))?;
    Ok(render_saved_summary(&report))
}

fn render_saved_summary(report: &SignReport) -> String {
    let name = report
        .signature_path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let base = if name.is_empty() {
        String::from("Signed and saved.")
    } else {
        format!("Signed and saved: {name}")
    };
    if let Some(ref below) = report.below_requested_level {
        format!("{base} ({below})")
    } else {
        base
    }
}

fn render_sign_error(error: &DocumentSignError) -> String {
    match error {
        DocumentSignError::Reader(ReaderSignError::Pin2ChangeRequired) => {
            PIN2_CHANGE_NOTICE.to_owned()
        }
        DocumentSignError::Reader(ReaderSignError::NeedCan) => {
            String::from("This contactless card needs its card access number (CAN).")
        }
        DocumentSignError::Reader(ReaderSignError::DisplayedCard(_)) => {
            String::from("The card in the reader changed before signing.")
        }
        _ => format!("{error}"),
    }
}

fn start_verify_documents() {
    let files = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        if state.card_busy || state.queued_files.is_empty() {
            return None;
        }
        state.card_busy = true;
        state.transient = TransientStatus::Busy(String::from("Verifying…"));
        Some(state.queued_files.clone())
    });
    let Some(files) = files else {
        return;
    };
    sync_and_relayout();
    std::thread::spawn(move || {
        let mut sections: Vec<String> = Vec::new();
        for path in &files {
            let name = path.file_name().map_or_else(
                || path.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            match verify_file(path, refineid_doc_sign::now_date_time()) {
                Ok(report) => sections.push(render(&name, &report).replace('\n', "\r\n")),
                Err(error) => sections.push(format!("{name}: {error}")),
            }
        }
        inbox_post(InboxItem::VerifyDone(Ok(sections.join("\r\n\r\n"))));
    });
}

fn set_transient_error(message: String) {
    STATE.with(|cell| {
        if let Some(state) = cell.borrow_mut().as_mut() {
            state.transient = TransientStatus::Error(message);
        }
    });
    sync_and_relayout();
}

fn sync_and_relayout() {
    sync_control_texts();
    relayout();
}

fn sync_control_texts() {
    let batch = STATE.with(|cell| {
        let guard = cell.borrow();
        let state = guard.as_ref()?;
        let status_line = match &state.transient {
            TransientStatus::Busy(msg) | TransientStatus::Error(msg) => msg.clone(),
            TransientStatus::Saved { text, .. } => text.clone(),
            TransientStatus::None => state.card.holder_name.clone().unwrap_or_else(|| {
                if state.card.readers.is_empty() {
                    String::from("Connect a card reader.")
                } else if state.card_busy {
                    String::from("Reading information…")
                } else {
                    String::from("Insert the card into the reader.")
                }
            }),
        };
        let can_sign = card_can_sign(state);
        let prompt = if can_sign {
            "Drop documents here to sign or verify them."
        } else {
            "Drop documents here to verify them."
        };
        let doc_lines: Vec<String> = state
            .queued_files
            .iter()
            .map(|p| {
                p.file_name().map_or_else(
                    || p.display().to_string(),
                    |n| n.to_string_lossy().into_owned(),
                )
            })
            .collect();
        let title = match state.card.activation {
            ActivationRole::Normal => "PIN Codes",
            ActivationRole::CitizenActivation => "Identity card activation",
            ActivationRole::OrganizationActivation => "Organisation card activation",
        };
        let mode = state.pin_mode.min(pin::MODES.len().saturating_sub(1));
        let attempts_text = state
            .card
            .attempts_footer
            .as_ref()
            .map_or("", |(text, _)| text.as_str());

        let mut texts = vec![
            (state.main_ctls.status_text, status_line),
            (state.main_ctls.drop_prompt, prompt.to_owned()),
            (state.main_ctls.doc_list, doc_lines.join("\r\n")),
            (state.pin_ctls.title, title.to_owned()),
            (
                state.pin_ctls.notice,
                state.card.attention.notice().to_owned(),
            ),
            (state.pin_ctls.submit_btn, pin::MODES[mode].to_owned()),
            (state.pin_ctls.result_label, state.pin_result_text.clone()),
            (state.pin_ctls.attempts_label, attempts_text.to_owned()),
        ];
        if let Some(ref report) = state.verify_report {
            texts.push((state.main_ctls.verify_text, report.clone()));
        }
        for (idx, label) in pin::FIELDS[mode].iter().enumerate() {
            texts.push((state.pin_ctls.labels[idx], (*label).to_owned()));
        }

        let enable_main = !state.card_busy && !matches!(state.transient, TransientStatus::Error(_));
        let enables = [
            (state.main_ctls.sign_btn, enable_main && can_sign),
            (state.main_ctls.verify_btn, enable_main),
            (state.main_ctls.choose_docs_btn, !state.card_busy),
            (state.main_ctls.add_docs_btn, !state.card_busy),
            (state.main_ctls.clear_docs_btn, !state.card_busy),
            (state.main_ctls.pin_codes_btn, !state.card_busy),
            (state.pin_ctls.submit_btn, !state.card_busy),
        ];
        Some((texts, enables))
    });

    if let Some((texts, enables)) = batch {
        for (hwnd, text) in texts {
            set_text(hwnd, &text);
        }
        for (hwnd, enabled) in enables {
            let _ = unsafe { EnableWindow(hwnd, enabled) };
        }
    }
}

#[derive(Default)]
struct LayoutBatch {
    hide: Vec<HWND>,
    places: Vec<(HWND, i32, i32, i32, i32)>,
}

impl LayoutBatch {
    fn queue(&mut self, hwnd: HWND, x: i32, y: i32, w: i32, h: i32) {
        self.places.push((hwnd, x, y, w, h));
    }
}

fn relayout() {
    let plan = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let state = guard.as_mut()?;
        let mut client = RECT::default();
        let _ = unsafe { GetClientRect(state.main, &raw mut client) };
        let width = (client.right - client.left).max(MIN_WINDOW_W);
        let height = (client.bottom - client.top).max(MIN_WINDOW_H);
        let content_w = (width - OUTER_PAD * HALF_DIVISOR).max(0);
        state.paint_layout = PaintLayout::default();

        let mut ops = LayoutBatch {
            hide: all_child_handles(state),
            places: Vec::new(),
        };

        match state.view {
            ActiveView::Main => layout_main_view(state, &mut ops, content_w, height),
            ActiveView::PinCodes => layout_pin_view(state, &mut ops, content_w),
        }

        ops.queue(
            state.main_ctls.footer_version,
            OUTER_PAD,
            height - OUTER_PAD / HALF_DIVISOR - FOOTER_H,
            content_w,
            FOOTER_H,
        );
        Some((state.main, ops))
    });

    if let Some((main, ops)) = plan {
        for ctl in ops.hide {
            if !ops.places.iter().any(|(shown, ..)| *shown == ctl) {
                let _ = unsafe { ShowWindow(ctl, SW_HIDE) };
            }
        }
        for (hwnd, x, y, w, h) in ops.places {
            place(hwnd, x, y, w, h, true);
        }
        let _ = unsafe { InvalidateRect(Some(main), None, true) };
    }
}

fn layout_main_view(state: &mut AppState, ops: &mut LayoutBatch, content_w: i32, window_h: i32) {
    let mut y = layout_top_row(state, ops, content_w, OUTER_PAD);
    if state.card.pin2_requires_change {
        y = layout_pin2_notice(state, ops, content_w, y);
    }
    y = layout_drop_card(state, ops, content_w, window_h, y);
    let show_sign_cfg = state.verify_report.is_none()
        && !state.queued_files.is_empty()
        && card_can_sign(state)
        && !state.card.pin2_requires_change
        && (state.card.holder_name.is_some() || can_choose_pades(&state.queued_files));
    if show_sign_cfg {
        y = layout_sign_config(state, ops, content_w, y);
    }
    if !state.queued_files.is_empty() {
        y = layout_action_bar(state, ops, content_w, y);
    }
    if state.verify_report.is_some() {
        layout_verify_card(state, ops, content_w, window_h, y);
    }
}

fn layout_top_row(state: &mut AppState, ops: &mut LayoutBatch, content_w: i32, y: i32) -> i32 {
    let has_local_card = state.card.holder_name.is_some();
    let show_ok = matches!(state.transient, TransientStatus::Error(_));
    let show_reader_combo =
        matches!(state.transient, TransientStatus::None) && state.card.readers.len() > 1;
    let status_w = if has_local_card {
        content_w - TOP_ROW_H - TOP_ROW_GAP
    } else {
        content_w
    };
    let status_rect = RECT {
        left: OUTER_PAD,
        top: y,
        right: OUTER_PAD + status_w,
        bottom: y + TOP_ROW_H,
    };
    state.paint_layout.status_card = status_rect;
    let glyph_top = y + (TOP_ROW_H - GLYPH_SIZE) / HALF_DIVISOR;
    state.paint_layout.status_glyph = RECT {
        left: OUTER_PAD + CARD_PAD_X,
        top: glyph_top,
        right: OUTER_PAD + CARD_PAD_X + GLYPH_SIZE,
        bottom: glyph_top + GLYPH_SIZE,
    };

    let text_left = OUTER_PAD + CARD_PAD_X + GLYPH_SIZE + GLYPH_GAP;
    let mut text_right = status_rect.right - CARD_PAD_X;
    if show_ok {
        let ok_x = status_rect.right - CARD_PAD_X - OK_BTN_W;
        let ok_y = y + (TOP_ROW_H - OK_BTN_H) / HALF_DIVISOR;
        ops.queue(
            state.main_ctls.status_ok_btn,
            ok_x,
            ok_y,
            OK_BTN_W,
            OK_BTN_H,
        );
        text_right = ok_x - GLYPH_GAP;
    } else if show_reader_combo {
        let combo_x = status_rect.right - CARD_PAD_X - READER_COMBO_W;
        let combo_y = y + (TOP_ROW_H - READER_COMBO_H) / HALF_DIVISOR;
        ops.queue(
            state.main_ctls.reader_combo,
            combo_x,
            combo_y,
            READER_COMBO_W,
            READER_COMBO_DROP_H,
        );
        text_right = combo_x - GLYPH_GAP;
    }
    ops.queue(
        state.main_ctls.status_text,
        text_left,
        y + CARD_PAD_Y,
        (text_right - text_left).max(0),
        TOP_ROW_H - CARD_PAD_Y * HALF_DIVISOR,
    );
    if has_local_card {
        ops.queue(
            state.main_ctls.pin_codes_btn,
            status_rect.right + TOP_ROW_GAP,
            y,
            TOP_ROW_H,
            TOP_ROW_H,
        );
    }
    y + TOP_ROW_H + SECTION_GAP
}

fn layout_pin2_notice(state: &mut AppState, ops: &mut LayoutBatch, content_w: i32, y: i32) -> i32 {
    state.paint_layout.notice_card = Some(RECT {
        left: OUTER_PAD,
        top: y,
        right: OUTER_PAD + content_w,
        bottom: y + NOTICE_CARD_H,
    });
    ops.queue(
        state.main_ctls.pin2_notice_text,
        OUTER_PAD + CARD_PAD_X,
        y + CARD_PAD_Y / HALF_DIVISOR,
        content_w - CARD_PAD_X * HALF_DIVISOR,
        NOTICE_CARD_H - CARD_PAD_Y,
    );
    y + NOTICE_CARD_H + SECTION_GAP
}

fn layout_drop_card(
    state: &mut AppState,
    ops: &mut LayoutBatch,
    content_w: i32,
    window_h: i32,
    y: i32,
) -> i32 {
    let has_files = !state.queued_files.is_empty();
    let drop_h = if has_files {
        let show_cfg = state.verify_report.is_none()
            && card_can_sign(state)
            && !state.card.pin2_requires_change
            && (state.card.holder_name.is_some() || can_choose_pades(&state.queued_files));
        let show_fmt = show_cfg && can_choose_pades(&state.queued_files);
        let cfg_h = if show_cfg {
            let base = if state.card.holder_name.is_some() {
                SIGN_CFG_BASE_H + if show_fmt { SIGN_CFG_FORMAT_EXTRA_H } else { 0 }
            } else {
                SEGMENT_TRACK_H + CARD_PAD_Y * HALF_DIVISOR
            };
            base + SECTION_GAP
        } else {
            0
        };
        let verify_h = if state.verify_report.is_some() {
            VERIFY_CARD_H + SECTION_GAP
        } else {
            0
        };
        let reserved = cfg_h + ACTION_BAR_H + SECTION_GAP + verify_h + FOOTER_H + OUTER_PAD;
        (window_h - y - reserved).clamp(DROP_PILE_MIN_H, DROP_PILE_MAX_H)
    } else {
        DROP_EMPTY_H
    };
    let drop_rect = RECT {
        left: OUTER_PAD,
        top: y,
        right: OUTER_PAD + content_w,
        bottom: y + drop_h,
    };
    state.paint_layout.drop_card = Some(drop_rect);

    if has_files {
        let list_h = (drop_h - PILE_FOOTER_H - CARD_PAD_Y * HALF_DIVISOR).max(FIELD_INPUT_H);
        ops.queue(
            state.main_ctls.doc_list,
            OUTER_PAD + CARD_PAD_X,
            y + CARD_PAD_Y,
            content_w - CARD_PAD_X * HALF_DIVISOR,
            list_h,
        );
        let div_y = drop_rect.bottom - PILE_FOOTER_H;
        state.paint_layout.drop_divider_y = Some(div_y);
        let btn_y = div_y + (PILE_FOOTER_H - PILE_ACTION_BTN_H) / HALF_DIVISOR;
        let clear_x = drop_rect.right - CARD_PAD_X - PILE_ACTION_BTN_W;
        let add_x = clear_x - PILE_BTN_GAP - PILE_ACTION_BTN_W;
        ops.queue(
            state.main_ctls.add_docs_btn,
            add_x,
            btn_y,
            PILE_ACTION_BTN_W,
            PILE_ACTION_BTN_H,
        );
        ops.queue(
            state.main_ctls.clear_docs_btn,
            clear_x,
            btn_y,
            PILE_ACTION_BTN_W,
            PILE_ACTION_BTN_H,
        );
    } else {
        state.paint_layout.drop_inner_dashed = Some(RECT {
            left: drop_rect.left + DROP_INNER_INSET,
            top: drop_rect.top + DROP_INNER_INSET,
            right: drop_rect.right - DROP_INNER_INSET,
            bottom: drop_rect.bottom - DROP_INNER_INSET,
        });
        let block_h = DROP_PROMPT_H + SECTION_GAP + DROP_BTN_H;
        let start_y = y + (drop_h - block_h) / HALF_DIVISOR;
        ops.queue(
            state.main_ctls.drop_prompt,
            OUTER_PAD + CARD_PAD_X,
            start_y,
            content_w - CARD_PAD_X * HALF_DIVISOR,
            DROP_PROMPT_H,
        );
        ops.queue(
            state.main_ctls.choose_docs_btn,
            OUTER_PAD + (content_w - DROP_BTN_W) / HALF_DIVISOR,
            start_y + DROP_PROMPT_H + SECTION_GAP,
            DROP_BTN_W,
            DROP_BTN_H,
        );
    }
    y + drop_h + SECTION_GAP
}

fn layout_sign_config(state: &mut AppState, ops: &mut LayoutBatch, content_w: i32, y: i32) -> i32 {
    let show_fmt = can_choose_pades(&state.queued_files);
    let show_pin = state.card.holder_name.is_some();
    let cfg_h = if show_pin {
        SIGN_CFG_BASE_H + if show_fmt { SIGN_CFG_FORMAT_EXTRA_H } else { 0 }
    } else {
        SEGMENT_TRACK_H + CARD_PAD_Y * HALF_DIVISOR
    };
    state.paint_layout.sign_cfg_card = Some(RECT {
        left: OUTER_PAD,
        top: y,
        right: OUTER_PAD + content_w,
        bottom: y + cfg_h,
    });
    let mut cy = y + CARD_PAD_Y;
    if show_fmt {
        let track_w = content_w - CARD_PAD_X * HALF_DIVISOR;
        let track_rect = RECT {
            left: OUTER_PAD + CARD_PAD_X,
            top: cy,
            right: OUTER_PAD + CARD_PAD_X + track_w,
            bottom: cy + SEGMENT_TRACK_H,
        };
        state.paint_layout.format_track = Some(track_rect);
        let seg_w = (track_w - SEGMENT_INSET * HALF_DIVISOR - SEGMENT_GAP) / HALF_DIVISOR;
        let seg_h = SEGMENT_TRACK_H - SEGMENT_INSET * HALF_DIVISOR;
        ops.queue(
            state.main_ctls.fmt_pdf_btn,
            track_rect.left + SEGMENT_INSET,
            track_rect.top + SEGMENT_INSET,
            seg_w,
            seg_h,
        );
        ops.queue(
            state.main_ctls.fmt_asice_btn,
            track_rect.left + SEGMENT_INSET + seg_w + SEGMENT_GAP,
            track_rect.top + SEGMENT_INSET,
            seg_w,
            seg_h,
        );
        cy += SEGMENT_TRACK_H + SECTION_GAP;
    }
    if show_pin {
        ops.queue(
            state.main_ctls.sign_pin_label,
            OUTER_PAD + CARD_PAD_X,
            cy,
            content_w - CARD_PAD_X * HALF_DIVISOR,
            FIELD_LABEL_H,
        );
        cy += FIELD_LABEL_H + SEGMENT_INSET;
        let edit_w = content_w - CARD_PAD_X * HALF_DIVISOR - EYE_BTN_W - EYE_BTN_GAP;
        ops.queue(
            state.main_ctls.sign_pin_edit,
            OUTER_PAD + CARD_PAD_X,
            cy,
            edit_w,
            FIELD_INPUT_H,
        );
        ops.queue(
            state.main_ctls.sign_pin_eye,
            OUTER_PAD + CARD_PAD_X + edit_w + EYE_BTN_GAP,
            cy,
            EYE_BTN_W,
            FIELD_INPUT_H,
        );
    }
    y + cfg_h + SECTION_GAP
}

fn layout_action_bar(state: &AppState, ops: &mut LayoutBatch, content_w: i32, y: i32) -> i32 {
    let show_sign = card_can_sign(state) && !state.card.pin2_requires_change;
    if show_sign {
        let total_w = ACTION_BTN_W * HALF_DIVISOR + ACTION_BTN_GAP;
        let start_x = OUTER_PAD + (content_w - total_w) / HALF_DIVISOR;
        ops.queue(
            state.main_ctls.verify_btn,
            start_x,
            y,
            ACTION_BTN_W,
            ACTION_BAR_H,
        );
        ops.queue(
            state.main_ctls.sign_btn,
            start_x + ACTION_BTN_W + ACTION_BTN_GAP,
            y,
            ACTION_BTN_W,
            ACTION_BAR_H,
        );
    } else {
        let start_x = OUTER_PAD + (content_w - ACTION_BTN_W) / HALF_DIVISOR;
        ops.queue(
            state.main_ctls.verify_btn,
            start_x,
            y,
            ACTION_BTN_W,
            ACTION_BAR_H,
        );
    }
    y + ACTION_BAR_H + SECTION_GAP
}

fn layout_verify_card(
    state: &mut AppState,
    ops: &mut LayoutBatch,
    content_w: i32,
    window_h: i32,
    y: i32,
) {
    let avail_h = (window_h - y - FOOTER_H - OUTER_PAD).max(VERIFY_CARD_H / HALF_DIVISOR);
    let verify_h = avail_h.min(VERIFY_CARD_H);
    let verify_rect = RECT {
        left: OUTER_PAD,
        top: y,
        right: OUTER_PAD + content_w,
        bottom: y + verify_h,
    };
    state.paint_layout.verify_card = Some(verify_rect);
    let text_h =
        (verify_h - VERIFY_DONE_H - CARD_PAD_Y * HALF_DIVISOR - SEGMENT_GAP).max(FIELD_INPUT_H);
    ops.queue(
        state.main_ctls.verify_text,
        OUTER_PAD + CARD_PAD_X,
        y + CARD_PAD_Y,
        content_w - CARD_PAD_X * HALF_DIVISOR,
        text_h,
    );
    ops.queue(
        state.main_ctls.verify_done_btn,
        verify_rect.right - CARD_PAD_X - VERIFY_DONE_W,
        verify_rect.bottom - CARD_PAD_Y - VERIFY_DONE_H,
        VERIFY_DONE_W,
        VERIFY_DONE_H,
    );
}

fn layout_pin_view(state: &mut AppState, ops: &mut LayoutBatch, content_w: i32) {
    let mut y = OUTER_PAD;
    let is_activation = state.card.activation != ActivationRole::Normal;

    let title_x = if is_activation {
        OUTER_PAD
    } else {
        ops.queue(
            state.pin_ctls.back_btn,
            OUTER_PAD,
            y,
            BACK_BTN_W,
            BACK_BTN_H,
        );
        OUTER_PAD + BACK_BTN_W + INNER_PAD
    };
    ops.queue(
        state.pin_ctls.title,
        title_x,
        y,
        (OUTER_PAD + content_w - title_x).max(0),
        PIN_HEADER_H,
    );
    y += PIN_HEADER_H + SECTION_GAP;

    if !state.card.attention.notice().is_empty() {
        state.paint_layout.pin_notice_card = Some(RECT {
            left: OUTER_PAD,
            top: y,
            right: OUTER_PAD + content_w,
            bottom: y + PIN_RECOVERY_H,
        });
        ops.queue(
            state.pin_ctls.notice,
            OUTER_PAD + CARD_PAD_X,
            y + CARD_PAD_Y / HALF_DIVISOR,
            content_w - CARD_PAD_X * HALF_DIVISOR,
            PIN_RECOVERY_H - CARD_PAD_Y,
        );
        y += PIN_RECOVERY_H + SECTION_GAP;
    }

    if !is_activation {
        let track_rect = RECT {
            left: OUTER_PAD,
            top: y,
            right: OUTER_PAD + content_w,
            bottom: y + SEGMENT_TRACK_H,
        };
        state.paint_layout.pin_tabs_track = Some(track_rect);
        let tab_count_i32 = i32::try_from(PIN_TAB_SLOTS).unwrap_or(1);
        let seg_w = (content_w - SEGMENT_INSET * HALF_DIVISOR - SEGMENT_GAP * (tab_count_i32 - 1))
            / tab_count_i32;
        let seg_h = SEGMENT_TRACK_H - SEGMENT_INSET * HALF_DIVISOR;
        for (idx, btn) in state.pin_ctls.tab_btns.iter().enumerate() {
            let idx_i32 = i32::try_from(idx).unwrap_or(0);
            let x = track_rect.left + SEGMENT_INSET + idx_i32 * (seg_w + SEGMENT_GAP);
            ops.queue(*btn, x, track_rect.top + SEGMENT_INSET, seg_w, seg_h);
        }
        y += SEGMENT_TRACK_H + SECTION_GAP;
    }

    y = layout_pin_form(state, ops, content_w, y);

    if state.card.attempts_footer.is_some() {
        ops.queue(
            state.pin_ctls.attempts_label,
            OUTER_PAD,
            y,
            content_w,
            PIN_ATTEMPTS_H,
        );
    }
}

fn layout_pin_form(state: &mut AppState, ops: &mut LayoutBatch, content_w: i32, y: i32) -> i32 {
    let mode = state.pin_mode.min(pin::MODES.len().saturating_sub(1));
    let active_fields = pin::FIELDS[mode]
        .iter()
        .filter(|label| !label.is_empty())
        .count();
    let fields_i32 = i32::try_from(active_fields).unwrap_or(0);
    let has_result = !state.pin_result_text.is_empty();
    let form_h = CARD_PAD_Y * HALF_DIVISOR
        + fields_i32 * FIELD_ROW_STEP
        + PIN_SUBMIT_H
        + if has_result {
            SECTION_GAP + PIN_RESULT_H
        } else {
            0
        };
    state.paint_layout.pin_form_card = Some(RECT {
        left: OUTER_PAD,
        top: y,
        right: OUTER_PAD + content_w,
        bottom: y + form_h,
    });

    let inner_w = content_w - CARD_PAD_X * HALF_DIVISOR;
    let edit_w = inner_w - EYE_BTN_W - EYE_BTN_GAP;
    let mut fy = y + CARD_PAD_Y;
    for idx in 0..active_fields {
        ops.queue(
            state.pin_ctls.labels[idx],
            OUTER_PAD + CARD_PAD_X,
            fy,
            inner_w,
            FIELD_LABEL_H,
        );
        ops.queue(
            state.pin_ctls.edits[idx],
            OUTER_PAD + CARD_PAD_X,
            fy + FIELD_LABEL_H + SEGMENT_INSET,
            edit_w,
            FIELD_INPUT_H,
        );
        ops.queue(
            state.pin_ctls.eyes[idx],
            OUTER_PAD + CARD_PAD_X + edit_w + EYE_BTN_GAP,
            fy + FIELD_LABEL_H + SEGMENT_INSET,
            EYE_BTN_W,
            FIELD_INPUT_H,
        );
        fy += FIELD_ROW_STEP;
    }
    ops.queue(
        state.pin_ctls.submit_btn,
        OUTER_PAD + CARD_PAD_X,
        fy,
        PIN_SUBMIT_W,
        PIN_SUBMIT_H,
    );
    if has_result {
        ops.queue(
            state.pin_ctls.result_label,
            OUTER_PAD + CARD_PAD_X,
            fy + PIN_SUBMIT_H + SECTION_GAP,
            inner_w,
            PIN_RESULT_H,
        );
    }
    y + form_h + SECTION_GAP
}

fn all_child_handles(state: &AppState) -> Vec<HWND> {
    let mut list = vec![
        state.main_ctls.status_text,
        state.main_ctls.reader_combo,
        state.main_ctls.status_ok_btn,
        state.main_ctls.pin_codes_btn,
        state.main_ctls.pin2_notice_text,
        state.main_ctls.drop_prompt,
        state.main_ctls.choose_docs_btn,
        state.main_ctls.doc_list,
        state.main_ctls.add_docs_btn,
        state.main_ctls.clear_docs_btn,
        state.main_ctls.fmt_pdf_btn,
        state.main_ctls.fmt_asice_btn,
        state.main_ctls.sign_pin_label,
        state.main_ctls.sign_pin_edit,
        state.main_ctls.sign_pin_eye,
        state.main_ctls.verify_btn,
        state.main_ctls.sign_btn,
        state.main_ctls.verify_text,
        state.main_ctls.verify_done_btn,
        state.pin_ctls.back_btn,
        state.pin_ctls.title,
        state.pin_ctls.notice,
        state.pin_ctls.submit_btn,
        state.pin_ctls.result_label,
        state.pin_ctls.attempts_label,
    ];
    list.extend_from_slice(&state.pin_ctls.tab_btns);
    list.extend_from_slice(&state.pin_ctls.labels);
    list.extend_from_slice(&state.pin_ctls.edits);
    list.extend_from_slice(&state.pin_ctls.eyes);
    list
}

const fn card_can_sign(state: &AppState) -> bool {
    if state.card.holder_name.is_some() {
        matches!(state.card.activation, ActivationRole::Normal)
            && !matches!(
                state.card.attention,
                identity::CardAttention::ResetPin2 | identity::CardAttention::UseOtherSoftware
            )
    } else {
        state.card.phone_signer_available
    }
}

const fn is_attention_critical(attention: identity::CardAttention) -> bool {
    matches!(
        attention,
        identity::CardAttention::ResetPin1
            | identity::CardAttention::ResetPin2
            | identity::CardAttention::UseOtherSoftware
    )
}

fn clean_holder_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        String::from("Identity card")
    } else {
        trimmed.to_owned()
    }
}

fn can_choose_pades(files: &[PathBuf]) -> bool {
    files.len() == 1
        && files[0]
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pdf"))
}

fn apply_password_mask(edit: HWND, revealed: bool) {
    let mask = if revealed { 0 } else { BULLET_PASSWORD_CHAR };
    let _ = send(edit, EM_SETPASSWORDCHAR, mask, 0);
    let _ = unsafe { InvalidateRect(Some(edit), None, true) };
}

fn edit_secret(edit: HWND) -> Vec<u8> {
    let len = usize::try_from(send(edit, WM_GETTEXTLENGTH, 0, 0)).unwrap_or(0);
    let mut wide = vec![0u16; len.saturating_add(1)];
    let got = usize::try_from(send(
        edit,
        WM_GETTEXT,
        wide.len(),
        wide.as_mut_ptr() as isize,
    ))
    .unwrap_or(0);
    let mut bytes = Vec::with_capacity(got);
    for &unit in &wide[..got] {
        bytes.push(u8::try_from(unit).unwrap_or(b'?'));
    }
    wide.zeroize();
    bytes
}

fn get_text(hwnd: HWND) -> String {
    let len = usize::try_from(send(hwnd, WM_GETTEXTLENGTH, 0, 0)).unwrap_or(0);
    let mut wide = vec![0u16; len.saturating_add(1)];
    let got = usize::try_from(send(
        hwnd,
        WM_GETTEXT,
        wide.len(),
        wide.as_mut_ptr() as isize,
    ))
    .unwrap_or(0);
    String::from_utf16_lossy(&wide[..got])
}

fn make_static(
    parent: HWND,
    id: u16,
    text: &str,
    extra_style: u32,
    font: HFONT,
) -> windows::core::Result<HWND> {
    make_child(parent, w!("STATIC"), text, extra_style, id, font)
}

fn make_owner_button(
    parent: HWND,
    id: u16,
    text: &str,
    font: HFONT,
) -> windows::core::Result<HWND> {
    make_child(
        parent,
        w!("BUTTON"),
        text,
        u32::try_from(BS_OWNERDRAW).unwrap_or(0) | WS_TABSTOP.0,
        id,
        font,
    )
}

unsafe extern "system" fn secret_edit_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    subclass_id: usize,
    _ref_data: usize,
) -> LRESULT {
    match message {
        // Prevent copying or cutting revealed PIN/PUK digits to the clipboard.
        WM_COPY | WM_CUT => LRESULT(0),
        WM_NCDESTROY => {
            let _ = unsafe { RemoveWindowSubclass(hwnd, Some(secret_edit_proc), subclass_id) };
            unsafe { DefSubclassProc(hwnd, message, wparam, lparam) }
        }
        _ => unsafe { DefSubclassProc(hwnd, message, wparam, lparam) },
    }
}

fn make_password_edit(parent: HWND, id: u16, font: HFONT) -> windows::core::Result<HWND> {
    let edit = make_child(
        parent,
        w!("EDIT"),
        "",
        u32::try_from(ES_PASSWORD | ES_AUTOHSCROLL).unwrap_or(0) | WS_BORDER.0 | WS_TABSTOP.0,
        id,
        font,
    )?;
    apply_password_mask(edit, false);
    let _ = unsafe { SetWindowSubclass(edit, Some(secret_edit_proc), SECRET_EDIT_SUBCLASS_ID, 0) };
    Ok(edit)
}

fn make_child(
    parent: HWND,
    class: PCWSTR,
    text: &str,
    style: u32,
    id: u16,
    font: HFONT,
) -> windows::core::Result<HWND> {
    let wide = HSTRING::from(text);
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            class,
            &wide,
            WS_CHILD | WS_CLIPSIBLINGS | WINDOW_STYLE(style),
            0,
            0,
            0,
            0,
            Some(parent),
            Some(HMENU(usize::from(id) as *mut core::ffi::c_void)),
            None,
            None,
        )
    }?;
    let _ = send(hwnd, WM_SETFONT, font.0 as usize, 1);
    Ok(hwnd)
}

fn place(hwnd: HWND, x: i32, y: i32, w: i32, h: i32, show: bool) {
    if !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
        return;
    }
    let _ = unsafe { MoveWindow(hwnd, x, y, w.max(0), h.max(0), true) };
    let _ = unsafe { ShowWindow(hwnd, if show { SW_SHOW } else { SW_HIDE }) };
}

fn combo_add(combo: HWND, text: &str) {
    let wide = utf16_nul(text);
    let _ = send(combo, CB_ADDSTRING, 0, wide.as_ptr() as isize);
}

fn set_text(hwnd: HWND, text: &str) {
    let wide = utf16_nul(text);
    let _ = send(hwnd, WM_SETTEXT, 0, wide.as_ptr() as isize);
}

fn send(hwnd: HWND, message: u32, wparam: usize, lparam: isize) -> isize {
    unsafe { SendMessageW(hwnd, message, Some(WPARAM(wparam)), Some(LPARAM(lparam))) }.0
}

fn ui_font(height: i32, weight: i32) -> HFONT {
    let mut metrics = NONCLIENTMETRICSW {
        cbSize: u32::try_from(size_of::<NONCLIENTMETRICSW>()).unwrap_or(u32::MAX),
        ..NONCLIENTMETRICSW::default()
    };
    if unsafe {
        SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            metrics.cbSize,
            Some((&raw mut metrics).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    }
    .is_ok()
    {
        metrics.lfMessageFont.lfHeight = height;
        metrics.lfMessageFont.lfWeight = weight;
        let font = unsafe { CreateFontIndirectW(&raw const metrics.lfMessageFont) };
        if !font.0.is_null() {
            return font;
        }
    }
    let face = utf16_nul("Segoe UI");
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            FONT_OUTPUT_PRECISION(0),
            FONT_CLIP_PRECISION(0),
            DEFAULT_QUALITY,
            0,
            PCWSTR(face.as_ptr()),
        )
    }
}

fn release_gdi_handles(
    gdiplus: usize,
    canvas_brush: HBRUSH,
    card_brush: HBRUSH,
    font_body: HFONT,
    font_semibold: HFONT,
    font_title: HFONT,
    font_caption: HFONT,
) {
    for handle in [
        canvas_brush.into(),
        card_brush.into(),
        font_body.into(),
        font_semibold.into(),
        font_title.into(),
        font_caption.into(),
    ] {
        let _ = unsafe { DeleteObject(handle) };
    }
    if gdiplus != 0 {
        unsafe { GdiplusShutdown(gdiplus) };
    }
}

fn destroy_resources() {
    STATE.with(|cell| {
        if let Some(state) = cell.borrow_mut().take() {
            release_gdi_handles(
                state.gdiplus,
                state.canvas_brush,
                state.card_brush,
                state.font_body,
                state.font_semibold,
                state.font_title,
                state.font_caption,
            );
        }
    });
}

fn utf16_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn user_interface_language() -> StampLanguage {
    match unsafe { GetUserDefaultUILanguage() } & PRIMARY_LANG_MASK {
        LANG_FINNISH => StampLanguage::Finnish,
        LANG_SWEDISH => StampLanguage::Swedish,
        LANG_ESTONIAN => StampLanguage::Estonian,
        _ => StampLanguage::English,
    }
}
