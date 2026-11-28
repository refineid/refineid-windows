// Copyright 2026 Petri Koistinen
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied. See the License for the specific language governing
// permissions and limitations under the License.

//! Narrow C ABI for the `RefineID` Windows settings application.
//!
//! Raw pointers end in this crate. Reader names and card serials are copied
//! into owned Rust strings before use. Credential buffers are copied once
//! into zeroizing domain types and never enter JSON, logs, error messages, or
//! formatting. The safe card-management crate owns every protocol decision.

#![expect(
    unsafe_code,
    reason = "this crate is the deliberately narrow C ABI boundary used by the C# WinUI process"
)]
#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::c_char;
use std::ffi::CString;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use refineid_apdu::{PinRetries, StatusWord};
use refineid_auth::credentials::PIN_MAX_LENGTH;
use refineid_auth::{
    CardPinLengths, CredentialInputError, ManageOutcome, PasswordLengthRange, Pin1, Pin2,
    PinReferenceScheme, PinStatus, Puk, UnvalidatedSecret,
};
use refineid_card_manager_core::card_pin::{
    ActivateOptions, ActivatePreflightOutcome, ActivationEvidence, ActivationInput, CardPinError,
    ChangePinCredentials, ChangePinOptions, PIN2_CHANGE_NOTICE, PinActivation, PinManageSlot,
    UnblockPinOptions, UnblockPinTarget,
};
use refineid_card_manager_core::service::{self, CardSnapshot, ContactlessSnapshot};
use refineid_doc_sign::document::Format;
use refineid_doc_sign::pades::StampLanguage;
use refineid_doc_sign::service::reader::ReaderSignError;
use refineid_doc_sign::service::{LocalVerifyOutcome, SignReport};
use refineid_pace::{CAN_DIGITS, Can, UnvalidatedCan};
use refineid_pkcs15::TokenSerial;
use refineid_windows_credential_store::{read_can, save_can};
use refineid_windows_doc_sign::phone::{SigningSource, card_in_a_reader, current_source};
use refineid_windows_doc_sign::sign::{DocumentSignError, DocumentSignRequest, sign};
use refineid_windows_doc_sign::verify::{DocumentVerdict, VerifiedDocument, render, verify_file};
use refineid_windows_driver_probe::{self, LocalCardSupport};
use serde::Serialize;
use zeroize::Zeroizing;

/// JSON-view of the probe result exposed to the `WinUI` apps.
#[derive(Serialize)]
struct LocalCardSupportReport {
    state: &'static str,
    reader_count: Option<usize>,
}

const MAX_READER_NAME_BYTES: usize = 1_024;
const MAX_SERIAL_BYTES: usize = 256;
const MAX_SECRET_BYTES: usize = PIN_MAX_LENGTH;
const MAX_PATH_BYTES: usize = 4_096;
const MAX_PATHS_JSON_BYTES: usize = 262_144;
const MAX_REASON_BYTES: usize = 256;
const PIN1_SLOT: u8 = 1;
const PIN2_SLOT: u8 = 2;
/// The document formats the signing export takes.
const FORMAT_PADES: u8 = 1;
const FORMAT_ASICE: u8 = 2;

#[derive(Debug)]
struct ApiFailure {
    code: &'static str,
    message: String,
}

impl ApiFailure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Serialize)]
struct ApiError<'a> {
    code: &'a str,
    message: &'a str,
}

#[derive(Serialize)]
struct ApiEnvelope<'a, T> {
    ok: bool,
    data: Option<&'a T>,
    error: Option<ApiError<'a>>,
}

#[derive(Serialize)]
struct ReaderList {
    readers: Vec<String>,
}

#[derive(Serialize)]
struct CardKindFlagsDto {
    organization_card: bool,
    estonian_card: bool,
}

#[derive(Serialize)]
struct PinRequirementFlagsDto {
    pin1_awaits_activation: bool,
    pin2_awaits_activation: bool,
    pin2_requires_change_before_signing: bool,
}

#[derive(Serialize)]
struct CardSnapshotDto {
    reader: String,
    serial: String,
    person: String,
    model: String,
    #[serde(flatten)]
    card_kind: CardKindFlagsDto,
    retry_limit: u8,
    activation_code_length: Option<usize>,
    pin1_lengths: Option<LengthRangeDto>,
    pin2_lengths: Option<LengthRangeDto>,
    puk_lengths: Option<LengthRangeDto>,
    activation_state: &'static str,
    #[serde(flatten)]
    pin_requirements: PinRequirementFlagsDto,
    pin1: Option<CredentialStatusDto>,
    pin2: Option<CredentialStatusDto>,
    puk: Option<CredentialStatusDto>,
    pin1_changed: Option<bool>,
    pin2_changed: Option<bool>,
}

/// The digit counts the card accepts for one credential, which the form
/// takes its limits from. Absent when the card accepts no length.
#[derive(Serialize)]
struct LengthRangeDto {
    min: usize,
    max: usize,
}

impl From<PasswordLengthRange> for LengthRangeDto {
    fn from(range: PasswordLengthRange) -> Self {
        Self {
            min: range.min(),
            max: range.max(),
        }
    }
}

#[derive(Serialize)]
struct ContactlessSnapshotDto {
    reader: String,
    serial: String,
    person: String,
    pin1: Option<CredentialStatusDto>,
    pin2: Option<CredentialStatusDto>,
    puk: Option<CredentialStatusDto>,
}

#[derive(Serialize)]
struct CredentialStatusDto {
    state: &'static str,
    attempts_remaining: Option<u8>,
    status_word: Option<u16>,
}

#[derive(Serialize)]
struct MutationResult {
    succeeded: bool,
    outcome: &'static str,
    message: String,
    attempts_remaining: Option<u8>,
    status_word: Option<u16>,
}

impl From<CardSnapshot> for CardSnapshotDto {
    fn from(snapshot: CardSnapshot) -> Self {
        let model = snapshot.model_label();
        let pin2_requires_change_before_signing = snapshot.pin2_requires_change_before_signing();
        let retry_limit = snapshot.numbering.pin_retry_limit();
        Self {
            reader: snapshot.reader,
            serial: snapshot.serial.as_str().to_owned(),
            person: snapshot.person,
            model,
            card_kind: CardKindFlagsDto {
                organization_card: snapshot.numbering == PinReferenceScheme::Organizational,
                estonian_card: snapshot.numbering == PinReferenceScheme::Estonian,
            },
            retry_limit,
            activation_code_length: snapshot.activation_code_length,
            pin1_lengths: snapshot.lengths.pin1().accepted().map(LengthRangeDto::from),
            pin2_lengths: snapshot.lengths.pin2().accepted().map(LengthRangeDto::from),
            puk_lengths: snapshot.lengths.puk().accepted().map(LengthRangeDto::from),
            activation_state: activation_state_label(snapshot.activation),
            pin_requirements: PinRequirementFlagsDto {
                pin1_awaits_activation: snapshot.pin1_activation == PinActivation::AwaitsActivation,
                pin2_awaits_activation: snapshot.pin2_activation == PinActivation::AwaitsActivation,
                pin2_requires_change_before_signing,
            },
            pin1: snapshot.pin1.map(CredentialStatusDto::from_pin_status),
            pin2: snapshot.pin2.map(CredentialStatusDto::from_pin_status),
            puk: snapshot.puk.map(CredentialStatusDto::from_puk_status),
            pin1_changed: snapshot.pin1_changed,
            pin2_changed: snapshot.pin2_changed,
        }
    }
}

impl From<ContactlessSnapshot> for ContactlessSnapshotDto {
    fn from(snapshot: ContactlessSnapshot) -> Self {
        Self {
            reader: snapshot.reader,
            serial: snapshot.serial.as_str().to_owned(),
            person: snapshot.person,
            pin1: snapshot.pin1.map(CredentialStatusDto::from_pin_status),
            pin2: snapshot.pin2.map(CredentialStatusDto::from_pin_status),
            puk: snapshot.puk.map(CredentialStatusDto::from_puk_status),
        }
    }
}

/// A card read over contactless carries no ATR model label and no read of
/// its PIN lengths, so the scheme bounds stand for them; `EstEID` 2025 still
/// reports its `DF 2F` PIN 2 changed flag and PUK status inside PACE.
impl From<ContactlessSnapshot> for CardSnapshotDto {
    fn from(snapshot: ContactlessSnapshot) -> Self {
        let lengths = CardPinLengths::not_listed(snapshot.numbering);
        let pin2_requires_change_before_signing = snapshot.pin2_requires_change_before_signing();
        let retry_limit = snapshot.numbering.pin_retry_limit();
        let model = match snapshot.numbering {
            PinReferenceScheme::Estonian => "EstEID 2025 contactless".to_owned(),
            PinReferenceScheme::Organizational => "FINEID organization contactless".to_owned(),
            PinReferenceScheme::Citizen => "FINEID contactless".to_owned(),
        };
        Self {
            reader: snapshot.reader.clone(),
            serial: snapshot.serial.as_str().to_owned(),
            person: snapshot.person.clone(),
            model,
            card_kind: CardKindFlagsDto {
                organization_card: snapshot.numbering == PinReferenceScheme::Organizational,
                estonian_card: snapshot.numbering == PinReferenceScheme::Estonian,
            },
            retry_limit,
            activation_code_length: snapshot.activation_code_length(),
            pin1_lengths: lengths.pin1().accepted().map(LengthRangeDto::from),
            pin2_lengths: lengths.pin2().accepted().map(LengthRangeDto::from),
            puk_lengths: lengths.puk().accepted().map(LengthRangeDto::from),
            activation_state: activation_state_label(snapshot.activation()),
            pin_requirements: PinRequirementFlagsDto {
                pin1_awaits_activation: snapshot.pin1_activation()
                    == PinActivation::AwaitsActivation,
                pin2_awaits_activation: snapshot.pin2_activation()
                    == PinActivation::AwaitsActivation,
                pin2_requires_change_before_signing,
            },
            pin1: snapshot.pin1.map(CredentialStatusDto::from_pin_status),
            pin2: snapshot.pin2.map(CredentialStatusDto::from_pin_status),
            puk: snapshot.puk.map(CredentialStatusDto::from_puk_status),
            pin1_changed: None,
            pin2_changed: snapshot.pin2_changed,
        }
    }
}

impl CredentialStatusDto {
    const fn from_pin_status(status: PinStatus) -> Self {
        match status {
            PinStatus::Verified => Self::plain("verified"),
            PinStatus::Remaining(retries) => Self::retries("ready", retries),
            PinStatus::NoInfo => Self::plain("no_information"),
            PinStatus::Locked => Self::plain("locked"),
            PinStatus::Other(status_word) => Self::status_word("other", status_word.as_u16()),
        }
    }

    const fn from_puk_status(status: PinStatus) -> Self {
        match status {
            PinStatus::Remaining(retries) => Self::retries("ready", retries),
            PinStatus::Verified | PinStatus::NoInfo => Self::plain("no_information"),
            PinStatus::Locked => Self::plain("locked"),
            PinStatus::Other(status_word) => Self::status_word("other", status_word.as_u16()),
        }
    }

    const fn plain(state: &'static str) -> Self {
        Self {
            state,
            attempts_remaining: None,
            status_word: None,
        }
    }

    const fn retries(state: &'static str, retries: PinRetries) -> Self {
        Self {
            state,
            attempts_remaining: Some(retries.get()),
            status_word: None,
        }
    }

    const fn status_word(state: &'static str, status_word: u16) -> Self {
        Self {
            state,
            attempts_remaining: None,
            status_word: Some(status_word),
        }
    }
}

/// The activation evidence as the app's JSON names it.
const fn activation_state_label(activation: ActivationEvidence) -> &'static str {
    match activation {
        ActivationEvidence::Unactivated => "unactivated",
        ActivationEvidence::Activated => "activated",
    }
}

/// Free a UTF-8 JSON string returned by this library.
///
/// `json` must be either null or a pointer returned by one of the
/// `refineid_settings_*` functions in this library.
///
/// # Safety
///
/// A non-null `json` must be an unmodified pointer returned by this library,
/// and the caller must pass it to this function exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_settings_string_free(json: *mut c_char) {
    if json.is_null() {
        return;
    }
    // SAFETY: The C ABI contract above requires a pointer produced by
    // CString::into_raw in reply_json. Reconstructing it exactly once returns
    // the allocation to Rust.
    drop(unsafe { CString::from_raw(json) });
}

/// Enumerate card-present PC/SC readers.
#[unsafe(no_mangle)]
pub extern "C" fn refineid_settings_present_readers() -> *mut c_char {
    reply_json(|| {
        service::present_readers()
            .map(|readers| ReaderList { readers })
            .map_err(|error| ApiFailure::new("reader_enumeration_failed", error.to_string()))
    })
}

/// Whether a reader attached to this computer holds a card: the fact
/// by which [`refineid_settings_sign_document`] signs with that card
/// under the PIN 2 given here rather than on the paired phone.
#[unsafe(no_mangle)]
pub extern "C" fn refineid_settings_card_in_a_reader() -> bool {
    catch_unwind(card_in_a_reader).unwrap_or(false)
}

/// Probe whether this machine has a usable local FINEID card stack.
///
/// `ready` means the minidriver is registered and a reader is present;
/// `driver_not_installed` means the machine has no FINEID minidriver;
/// `no_reader` means the minidriver exists but no reader is enumerated.
#[unsafe(no_mangle)]
pub extern "C" fn refineid_settings_detect_local_card_support() -> *mut c_char {
    reply_json(|| Ok(detect_local_card_support()))
}

fn detect_local_card_support() -> LocalCardSupportReport {
    match refineid_windows_driver_probe::detect() {
        LocalCardSupport::Ready { reader_count } => LocalCardSupportReport {
            state: "ready",
            reader_count: Some(reader_count),
        },
        LocalCardSupport::NoReader => LocalCardSupportReport {
            state: "no_reader",
            reader_count: Some(0),
        },
        LocalCardSupport::DriverNotInstalled => LocalCardSupportReport {
            state: "driver_not_installed",
            reader_count: None,
        },
    }
}

/// A verified document: its verdict and the report as rendered, one
/// record per signature.
#[derive(Serialize)]
struct ContainerVerifyJson {
    container: String,
    /// `valid`, `indeterminate` or `not_valid`: only `valid` may show as
    /// valid.
    verdict: &'static str,
    report: String,
}

impl ContainerVerifyJson {
    /// The report of `file`, named by its file name.
    fn of(file: &std::path::Path, document: &VerifiedDocument) -> Self {
        let container = file.file_name().map_or_else(
            || file.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        );
        Self {
            report: render(&container, document),
            verdict: DocumentVerdict::of(&document.report).as_str(),
            container,
        }
    }
}

/// Verify a signed container (`.asice`, `.bdoc`) or a signed PDF: no
/// card, no PIN; the network is asked only about a signer's revocation
/// the file does not answer.
///
/// # Safety
///
/// `path` must point to `path_length` readable bytes of valid UTF-8 within
/// the documented path bound.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_settings_verify_container(
    path: *const u8,
    path_length: usize,
) -> *mut c_char {
    reply_json(|| {
        // SAFETY: The pointer and bound are validated before the read.
        let path = unsafe { copy_utf8(path, path_length, MAX_PATH_BYTES, "path") }?;
        let file = std::path::Path::new(&path);
        verify_file(file, refineid_doc_sign::now_date_time())
            .map(|report| ContainerVerifyJson::of(file, &report))
            .map_err(|error| ApiFailure::new("verify_failed", error.to_string()))
    })
}

/// A signed document: where it was written and what signed it.
#[derive(Serialize)]
struct DocumentSignJson {
    output_path: PathBuf,
    output_len: usize,
    signer_cn: Option<String>,
    /// Whether the written signature passed the local check; a skipped
    /// check counts as passed, a failed one does not.
    verified: bool,
    local_verify: String,
    /// Set only when a development build saved the document below the
    /// level a release build requires: the level reached and why.
    development_build: Option<String>,
}

impl From<SignReport> for DocumentSignJson {
    fn from(report: SignReport) -> Self {
        Self {
            output_path: report.signature_path,
            output_len: report.output_len,
            signer_cn: report.cert_subject_cn.map(|cn| cn.as_str().to_owned()),
            development_build: report
                .below_requested_level
                .as_ref()
                .map(ToString::to_string),
            verified: !matches!(report.local_verify, LocalVerifyOutcome::Failed(_)),
            local_verify: match report.local_verify {
                LocalVerifyOutcome::Ok => "ok".to_owned(),
                LocalVerifyOutcome::Failed(detail) => format!("failed: {detail}"),
                LocalVerifyOutcome::Skipped(reason) => format!("skipped: {reason}"),
            },
        }
    }
}

/// Sign a document with the card's qualified signature key.
///
/// The card in the single attached reader signs under `pin`, PIN 2; when
/// no reader holds a card, the card on the paired phone signs, and the
/// phone asks for PIN 2 on its own screen and takes none from here.
/// `pin_length` 0 gives no PIN.
///
/// `PAdES` goes into a copy of the PDF beside it, carrying the round
/// verification stamp in the language `language` names (a Windows
/// language identifier), an `ASiC-E` container beside any file. The
/// signature is timestamped by the default authority and carries its
/// validation material and an archive timestamp; the output is named by
/// the signature's time and never replaces a file. `format` is
/// `FORMAT_PADES` or `FORMAT_ASICE`; `reason` may be empty.
///
/// # Safety
///
/// `path` and `reason` must point to as many readable bytes of valid UTF-8
/// as their lengths say, within the documented bounds; a non-zero
/// `pin_length` means `pin` points to that many readable bytes within the
/// PIN bound.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_settings_sign_document(
    path: *const u8,
    path_length: usize,
    format: u8,
    language: u16,
    pin: *const u8,
    pin_length: usize,
    reason: *const u8,
    reason_length: usize,
) -> *mut c_char {
    reply_json(|| {
        // SAFETY: The pointer and bound are validated before the read.
        let path = unsafe { copy_utf8(path, path_length, MAX_PATH_BYTES, "path") }?;
        let format = parse_format(format)?;
        let reason = if reason_length == 0 {
            None
        } else {
            // SAFETY: As for `path`.
            Some(unsafe { copy_utf8(reason, reason_length, MAX_REASON_BYTES, "reason") }?)
        };
        let input = PathBuf::from(path);
        // SAFETY: `pin` pointer validity is part of this function's safety contract.
        unsafe {
            sign_documents_inner(
                vec![input],
                format,
                language,
                pin,
                pin_length,
                reason,
                None,
                None,
            )
        }
    })
}

/// Sign one or more documents with the card's qualified signature key,
/// optionally binding the signing transaction to a specific reader and
/// displayed card serial.
///
/// `paths_json` is a UTF-8 JSON array of one or more file paths. For
/// `FORMAT_PADES`, exactly one `.pdf` path is required; for `FORMAT_ASICE`,
/// all paths are packaged into one `ASiC-E` container.
///
/// # Safety
///
/// Every non-zero-length buffer pointer must address its accompanying number
/// of readable bytes for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_settings_sign_documents(
    paths_json: *const u8,
    paths_json_length: usize,
    format: u8,
    language: u16,
    pin: *const u8,
    pin_length: usize,
    reason: *const u8,
    reason_length: usize,
    reader: *const u8,
    reader_length: usize,
    expected_serial: *const u8,
    expected_serial_length: usize,
) -> *mut c_char {
    reply_json(|| {
        // SAFETY: Every pointer is validated and copied before use.
        let raw_paths =
            unsafe { copy_utf8(paths_json, paths_json_length, MAX_PATHS_JSON_BYTES, "paths") }?;
        let path_strings: Vec<String> = serde_json::from_str(&raw_paths).map_err(|_| {
            ApiFailure::new("invalid_paths", "Document paths must be a JSON array.")
        })?;
        if path_strings.is_empty() {
            return Err(ApiFailure::new(
                "empty_input",
                "Choose at least one file first.",
            ));
        }
        let mut paths = Vec::with_capacity(path_strings.len());
        for entry in path_strings {
            if entry.is_empty() || entry.len() > MAX_PATH_BYTES {
                return Err(ApiFailure::new(
                    "invalid_paths",
                    "Document path length is outside the accepted bound.",
                ));
            }
            paths.push(PathBuf::from(entry));
        }
        let format = parse_format(format)?;
        let reason = if reason_length == 0 {
            None
        } else {
            // SAFETY: Validated inside copy_utf8.
            Some(unsafe { copy_utf8(reason, reason_length, MAX_REASON_BYTES, "reason") }?)
        };
        let reader_filter = if reader_length == 0 {
            None
        } else {
            // SAFETY: Validated inside copy_utf8.
            Some(unsafe { copy_utf8(reader, reader_length, MAX_READER_NAME_BYTES, "reader") }?)
        };
        let expected_serial = if expected_serial_length == 0 {
            None
        } else {
            // SAFETY: Validated inside copy_utf8.
            Some(TokenSerial::new(unsafe {
                copy_utf8(
                    expected_serial,
                    expected_serial_length,
                    MAX_SERIAL_BYTES,
                    "card serial",
                )
            }?))
        };
        // SAFETY: `pin` pointer validity is part of this function's safety contract.
        unsafe {
            sign_documents_inner(
                paths,
                format,
                language,
                pin,
                pin_length,
                reason,
                reader_filter,
                expected_serial,
            )
        }
    })
}

/// Shared implementation for single- and multi-document signing exports.
///
/// # Safety
///
/// When `pin_length > 0`, `pin` must point to `pin_length` readable bytes.
#[expect(
    clippy::too_many_arguments,
    reason = "internal FFI helper mirrors the narrow C ABI parameters directly"
)]
unsafe fn sign_documents_inner(
    mut paths: Vec<PathBuf>,
    format: Format,
    language: u16,
    pin: *const u8,
    pin_length: usize,
    reason: Option<String>,
    reader_filter: Option<String>,
    expected_serial: Option<TokenSerial>,
) -> Result<DocumentSignJson, ApiFailure> {
    if paths.is_empty() {
        return Err(ApiFailure::new(
            "empty_input",
            "Choose at least one file first.",
        ));
    }
    if format == Format::Pades && (paths.len() > 1 || !is_pdf(&paths[0])) {
        return Err(ApiFailure::new(
            "not_pdf",
            "A PDF signature needs a .pdf file; other files go into a container.",
        ));
    }
    let source = if reader_filter.is_some() || expected_serial.is_some() {
        SigningSource::Reader
    } else {
        current_source()
    };
    let pin = match source {
        SigningSource::Reader if pin_length > 0 => {
            // SAFETY: The secret is copied into the signing service's
            // zeroizing PinBytes type.
            Some(unsafe { copy_signing_pin(pin, pin_length) }?)
        }
        SigningSource::Reader | SigningSource::Phone(_) => None,
    };
    let can = match source {
        SigningSource::Reader => {
            let filter = reader_filter.clone().map(service::reader_filter);
            service::contactless_lookup_atr(filter.as_ref())
                .ok()
                .flatten()
                .and_then(|atr| read_can(&atr).ok().flatten())
        }
        SigningSource::Phone(_) => None,
    };
    let input = paths.remove(0);
    let request = DocumentSignRequest {
        input,
        additional_inputs: paths,
        format,
        reason,
        stamp_language: StampLanguage::for_windows_language(language),
        reader_filter,
        can,
        expected_serial,
    };
    sign(source, request, pin)
        .map(DocumentSignJson::from)
        .map_err(|error| sign_error_to_api_failure(&error))
}

fn card_pin_error_to_api_failure(fallback_code: &'static str, error: &CardPinError) -> ApiFailure {
    match error {
        CardPinError::Pin2ChangeRequired => {
            ApiFailure::new("pin2_change_required", PIN2_CHANGE_NOTICE)
        }
        _ => ApiFailure::new(fallback_code, error.to_string()),
    }
}

fn sign_error_to_api_failure(error: &DocumentSignError) -> ApiFailure {
    match error {
        DocumentSignError::Reader(ReaderSignError::Pin2ChangeRequired) => {
            ApiFailure::new("pin2_change_required", PIN2_CHANGE_NOTICE)
        }
        DocumentSignError::Reader(ReaderSignError::DisplayedCard(_)) => {
            ApiFailure::new("card_changed", error.to_string())
        }
        DocumentSignError::Reader(ReaderSignError::NeedCan) => ApiFailure::new(
            "access_number_required",
            "The card on the contactless reader needs its access number once.",
        ),
        DocumentSignError::LocalBindingOnPhone => {
            ApiFailure::new("invalid_args", error.to_string())
        }
        _ => ApiFailure::new("sign_failed", error.to_string()),
    }
}

/// The document format a wire value names.
fn parse_format(format: u8) -> Result<Format, ApiFailure> {
    match format {
        FORMAT_PADES => Ok(Format::Pades),
        FORMAT_ASICE => Ok(Format::AsicECades),
        other => Err(ApiFailure::new(
            "invalid_format",
            format!("format {other} is not a document format"),
        )),
    }
}

fn is_pdf(input: &std::path::Path) -> bool {
    input
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("pdf"))
}

/// Inspect one selected contact-interface card without presenting a secret.
///
/// The returned JSON contains public card metadata and counter-safe
/// credential status only.
///
/// # Safety
///
/// `reader` must point to `reader_length` readable bytes for the duration of
/// the call. The bytes must contain UTF-8 and may not exceed the documented
/// reader-name bound.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_settings_inspect(
    reader: *const u8,
    reader_length: usize,
) -> *mut c_char {
    reply_json(|| {
        // SAFETY: The caller promises a readable buffer for reader_length
        // bytes. copy_utf8 validates the pointer, bound, and UTF-8 before the
        // value leaves this FFI frame.
        let reader = unsafe { copy_utf8(reader, reader_length, MAX_READER_NAME_BYTES, "reader") }?;
        let filter = service::reader_filter(reader);
        match service::inspect(Some(&filter)) {
            Ok(snapshot) => Ok(CardSnapshotDto::from(snapshot)),
            Err(contact_error) => inspect_over_contactless(&filter, &contact_error.to_string()),
        }
    })
}

/// A card on a contactless slot gives the contact inspection nothing, so it
/// is read under PACE with the CAN this user stored for its card family.
/// Without a stored CAN the caller is told to prime one; with no contactless
/// card at all the contact inspection's own failure stands.
fn inspect_over_contactless(
    filter: &service::ReaderFilter,
    contact_error: &str,
) -> Result<CardSnapshotDto, ApiFailure> {
    let contact_failure = || ApiFailure::new("card_inspection_failed", contact_error.to_owned());
    let Some(atr) = service::contactless_lookup_atr(Some(filter)).map_err(|_| contact_failure())?
    else {
        return Err(contact_failure());
    };
    match read_can(&atr) {
        // A stored CAN the card refuses belongs to another card of the same
        // family, or was typed wrong: priming again replaces it.
        Ok(Some(can)) => service::inspect_contactless(Some(filter), &can)
            .map(CardSnapshotDto::from)
            .map_err(|error| match error {
                CardPinError::AccessNumberRejected(_) => ApiFailure::new(
                    "access_number_required",
                    "The stored access number does not open this card; enter the card's own.",
                ),
                other => ApiFailure::new("card_inspection_failed", other.to_string()),
            }),
        Ok(None) => Err(ApiFailure::new(
            "access_number_required",
            "The card on the contactless reader needs its access number once.",
        )),
        Err(error) => Err(ApiFailure::new(
            "contactless_storage_failed",
            error.to_string(),
        )),
    }
}

/// Prove and enable contactless access with the selected reader and printed CAN.
///
/// This follows the current `RefineID-Apple` APDU order: SELECT MF, PACE,
/// then protected PKCS #15 reads. Only after that proof succeeds is the CAN
/// saved in this Windows user's Credential Manager for the Card Module. It
/// sends no PIN-bearing command.
///
/// # Safety
///
/// `reader` and `can` must point to their accompanying number of readable
/// bytes for the duration of the call. Reader bytes must contain UTF-8. CAN
/// bytes must contain exactly six ASCII digits.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_settings_prime_contactless(
    reader: *const u8,
    reader_length: usize,
    can: *const u8,
    can_length: usize,
) -> *mut c_char {
    reply_json(|| {
        // SAFETY: The input is pointer-checked, bounded, and copied.
        let reader = unsafe { copy_utf8(reader, reader_length, MAX_READER_NAME_BYTES, "reader") }?;
        // SAFETY: The input is pointer-checked, bounded, and copied.
        let can_bytes = Zeroizing::new(unsafe { copy_bytes(can, can_length, CAN_DIGITS, "CAN") }?);
        if can_bytes.len() != CAN_DIGITS {
            return Err(ApiFailure::new(
                "invalid_can",
                format!("CAN must contain exactly {CAN_DIGITS} digits"),
            ));
        }
        let mut can_digits = Zeroizing::new([0_u8; CAN_DIGITS]);
        can_digits.copy_from_slice(&can_bytes);
        let can_text = core::str::from_utf8(can_digits.as_slice())
            .map_err(|_| ApiFailure::new("invalid_can", "The CAN must contain six digits."))?
            .to_owned();
        let pace_can = Can::reconstruct(UnvalidatedCan::from_owned_text(can_text))
            .map_err(|error| ApiFailure::new("invalid_can", error.to_string()))?;
        let filter = service::reader_filter(reader);
        let snapshot = service::inspect_contactless(Some(&filter), &pace_can)
            .map_err(|error| ApiFailure::new("contactless_inspection_failed", error.to_string()))?;
        save_can(&snapshot.lookup_atr, &can_digits)
            .map_err(|error| ApiFailure::new("contactless_storage_failed", error.to_string()))?;
        Ok(ContactlessSnapshotDto::from(snapshot))
    })
}

/// Change PIN1 or PIN2 on the card bound to `serial`.
///
/// All secret buffers are consumed into zeroizing Rust types before the card
/// service is called. No secret appears in the JSON response.
///
/// # Safety
///
/// Each non-null pointer must address the accompanying number of readable
/// bytes for the duration of the call. Reader and serial buffers must be
/// UTF-8. Secret buffers are bounded to the FINEID stored credential length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_settings_change_pin(
    reader: *const u8,
    reader_length: usize,
    serial: *const u8,
    serial_length: usize,
    slot: u8,
    current_pin: *const u8,
    current_pin_length: usize,
    new_pin: *const u8,
    new_pin_length: usize,
    confirmation: *const u8,
    confirmation_length: usize,
) -> *mut c_char {
    reply_json(|| {
        // SAFETY: Every pointer is validated and copied before use.
        let reader = unsafe { copy_utf8(reader, reader_length, MAX_READER_NAME_BYTES, "reader") }?;
        // SAFETY: See the comment above.
        let serial = unsafe { copy_utf8(serial, serial_length, MAX_SERIAL_BYTES, "card serial") }?;
        let slot = parse_slot(slot)?;
        let credentials = match slot {
            PinManageSlot::Pin1 => {
                // SAFETY: Secret inputs are copied into zeroizing domain types.
                let current = unsafe {
                    copy_credential(
                        current_pin,
                        current_pin_length,
                        "current PIN",
                        Pin1::reconstruct,
                    )
                }?;
                // SAFETY: As above.
                let new = unsafe {
                    copy_confirmed_credential(
                        (new_pin, new_pin_length),
                        (confirmation, confirmation_length),
                        "new PIN",
                        "PIN confirmation",
                        Pin1::reconstruct,
                    )
                }?;
                ChangePinCredentials::Pin1 { current, new }
            }
            PinManageSlot::Pin2 => {
                // SAFETY: Secret inputs are copied into zeroizing domain types.
                let current = unsafe {
                    copy_credential(
                        current_pin,
                        current_pin_length,
                        "current PIN",
                        Pin2::reconstruct,
                    )
                }?;
                // SAFETY: As above.
                let new = unsafe {
                    copy_confirmed_credential(
                        (new_pin, new_pin_length),
                        (confirmation, confirmation_length),
                        "new PIN",
                        "PIN confirmation",
                        Pin2::reconstruct,
                    )
                }?;
                ChangePinCredentials::Pin2 { current, new }
            }
        };

        let report = service::change_pin(
            &TokenSerial::new(serial),
            ChangePinOptions {
                credentials,
                reader_filter: Some(reader),
            },
        )
        .map_err(|error| card_pin_error_to_api_failure("change_pin_failed", &error))?;
        Ok(change_result(report.outcome, report.slot))
    })
}

/// Unblock PIN1 or PIN2 and replace it with a new value.
///
/// # Safety
///
/// Each non-null pointer must address the accompanying number of readable
/// bytes for the duration of the call. Reader and serial buffers must be
/// UTF-8. Secret buffers are bounded to the FINEID stored credential length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_settings_unblock_pin(
    reader: *const u8,
    reader_length: usize,
    serial: *const u8,
    serial_length: usize,
    slot: u8,
    puk: *const u8,
    puk_length: usize,
    new_pin: *const u8,
    new_pin_length: usize,
    confirmation: *const u8,
    confirmation_length: usize,
) -> *mut c_char {
    reply_json(|| {
        // SAFETY: Every pointer is validated and copied before use.
        let reader = unsafe { copy_utf8(reader, reader_length, MAX_READER_NAME_BYTES, "reader") }?;
        // SAFETY: See the comment above.
        let serial = unsafe { copy_utf8(serial, serial_length, MAX_SERIAL_BYTES, "card serial") }?;
        let slot = parse_slot(slot)?;
        // SAFETY: Secret inputs are copied into zeroizing domain types.
        let puk = unsafe { copy_credential(puk, puk_length, "PUK", Puk::reconstruct) }?;
        let new_pin = match slot {
            PinManageSlot::Pin1 => {
                // SAFETY: As above.
                UnblockPinTarget::Pin1(unsafe {
                    copy_confirmed_credential(
                        (new_pin, new_pin_length),
                        (confirmation, confirmation_length),
                        "new PIN",
                        "PIN confirmation",
                        Pin1::reconstruct,
                    )
                }?)
            }
            PinManageSlot::Pin2 => {
                // SAFETY: As above.
                UnblockPinTarget::Pin2(unsafe {
                    copy_confirmed_credential(
                        (new_pin, new_pin_length),
                        (confirmation, confirmation_length),
                        "new PIN",
                        "PIN confirmation",
                        Pin2::reconstruct,
                    )
                }?)
            }
        };

        let report = service::unblock_pin(
            &TokenSerial::new(serial),
            UnblockPinOptions {
                puk,
                new_pin,
                reader_filter: Some(reader),
            },
        )
        .map_err(|error| card_pin_error_to_api_failure("unblock_pin_failed", &error))?;
        Ok(unblock_result(report.outcome, report.slot))
    })
}

/// Activate a card and set the initial value of each PIN that awaits
/// activation. A new PIN and its confirmation are both empty for a PIN
/// that does not await it.
///
/// # Safety
///
/// Each non-null pointer must address the accompanying number of readable
/// bytes for the duration of the call. Reader and serial buffers must be
/// UTF-8. Secret buffers are bounded to the FINEID stored credential length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_settings_activate(
    reader: *const u8,
    reader_length: usize,
    serial: *const u8,
    serial_length: usize,
    activation_code: *const u8,
    activation_code_length: usize,
    new_pin1: *const u8,
    new_pin1_length: usize,
    pin1_confirmation: *const u8,
    pin1_confirmation_length: usize,
    new_pin2: *const u8,
    new_pin2_length: usize,
    pin2_confirmation: *const u8,
    pin2_confirmation_length: usize,
    allow_reactivate: u8,
) -> *mut c_char {
    reply_json(|| {
        // SAFETY: Every pointer is validated and copied before use.
        let reader = unsafe { copy_utf8(reader, reader_length, MAX_READER_NAME_BYTES, "reader") }?;
        // SAFETY: See the comment above.
        let serial = unsafe { copy_utf8(serial, serial_length, MAX_SERIAL_BYTES, "card serial") }?;
        // SAFETY: Secret inputs are copied into zeroizing domain types.
        let activation_code = unsafe {
            copy_activation_input(activation_code, activation_code_length, "activation PIN")
        }?;
        // SAFETY: As above; an empty pair names a PIN the card does not
        // ask for.
        let new_pin1 = unsafe {
            copy_optional_credential_pair(
                (new_pin1, new_pin1_length),
                (pin1_confirmation, pin1_confirmation_length),
                "new Basic PIN 1",
                "Basic PIN 1 confirmation",
                Pin1::reconstruct,
            )
        }?;
        // SAFETY: As above.
        let new_pin2 = unsafe {
            copy_optional_credential_pair(
                (new_pin2, new_pin2_length),
                (pin2_confirmation, pin2_confirmation_length),
                "new Signature PIN 2",
                "Signature PIN 2 confirmation",
                Pin2::reconstruct,
            )
        }?;

        let filter = service::reader_filter(reader);
        let report = service::activate(
            &TokenSerial::new(serial),
            Some(&filter),
            ActivateOptions {
                activation_code,
                new_pin1,
                new_pin2,
                allow_reactivate: allow_reactivate != 0,
            },
        )
        .map_err(|error| ApiFailure::new("activation_failed", error.to_string()))?;
        Ok(activation_result(&report))
    })
}

fn change_result(outcome: ManageOutcome, slot: PinManageSlot) -> MutationResult {
    let label = slot.label();
    match outcome {
        ManageOutcome::Ok => MutationResult {
            succeeded: true,
            outcome: "changed",
            message: format!("{label} was changed successfully."),
            attempts_remaining: None,
            status_word: None,
        },
        ManageOutcome::WrongCredential { retries_left } => MutationResult {
            succeeded: false,
            outcome: "wrong_current_pin",
            message: format!(
                "The current {label} was rejected. {} attempts remain.",
                retries_left.get()
            ),
            attempts_remaining: Some(retries_left.get()),
            status_word: None,
        },
        ManageOutcome::Locked => MutationResult {
            succeeded: false,
            outcome: "locked",
            message: format!("{label} is blocked. The PUK can set a new {label}."),
            attempts_remaining: None,
            status_word: None,
        },
        ManageOutcome::Other(StatusWord::WrongLength) => MutationResult {
            succeeded: false,
            outcome: "host_length_error",
            message: "The card rejected the command shape. This is a software error.".to_owned(),
            attempts_remaining: None,
            status_word: Some(StatusWord::WrongLength.as_u16()),
        },
        ManageOutcome::Other(status_word) => {
            let raw = status_word.as_u16();
            MutationResult {
                succeeded: false,
                outcome: "card_rejected",
                message: format!("The card rejected the request (status {raw:#06X})."),
                attempts_remaining: None,
                status_word: Some(raw),
            }
        }
    }
}

fn unblock_result(outcome: ManageOutcome, slot: PinManageSlot) -> MutationResult {
    let label = slot.label();
    match outcome {
        ManageOutcome::Ok => MutationResult {
            succeeded: true,
            outcome: "unblocked",
            message: format!("{label} was recovered and replaced successfully."),
            attempts_remaining: None,
            status_word: None,
        },
        ManageOutcome::WrongCredential { retries_left } => MutationResult {
            succeeded: false,
            outcome: "wrong_puk",
            message: format!(
                "The recovery code was rejected. {} recovery attempts remain.",
                retries_left.get()
            ),
            attempts_remaining: Some(retries_left.get()),
            status_word: None,
        },
        ManageOutcome::Locked => MutationResult {
            succeeded: false,
            outcome: "puk_locked",
            message: "The recovery code is blocked. The card must be replaced.".to_owned(),
            attempts_remaining: None,
            status_word: None,
        },
        ManageOutcome::Other(StatusWord::WrongLength) => MutationResult {
            succeeded: false,
            outcome: "host_length_error",
            message: "The card rejected the command shape. This is a software error.".to_owned(),
            attempts_remaining: None,
            status_word: Some(StatusWord::WrongLength.as_u16()),
        },
        ManageOutcome::Other(status_word) => {
            let raw = status_word.as_u16();
            MutationResult {
                succeeded: false,
                outcome: "card_rejected",
                message: format!("The card rejected the request (status {raw:#06X})."),
                attempts_remaining: None,
                status_word: Some(raw),
            }
        }
    }
}

fn activation_result(
    report: &refineid_card_manager_core::card_pin::ActivateReport,
) -> MutationResult {
    let refused = matches!(
        report.preflight,
        ActivatePreflightOutcome::NothingAwaits { .. }
    ) && report.pin1_outcome.is_none()
        && report.pin2_outcome.is_none();
    if refused {
        return MutationResult {
            succeeded: false,
            outcome: "already_activated",
            message: "The card already looks activated. No activation command was sent.".to_owned(),
            attempts_remaining: None,
            status_word: None,
        };
    }
    match (report.pin1_outcome, report.pin2_outcome) {
        (Some(ManageOutcome::Ok) | None, Some(ManageOutcome::Ok))
        | (Some(ManageOutcome::Ok), None) => MutationResult {
            succeeded: true,
            outcome: "activated",
            message: "The card was activated and both PIN values were set.".to_owned(),
            attempts_remaining: None,
            status_word: None,
        },
        (Some(pin1), pin2) => {
            let first = unblock_result(pin1, PinManageSlot::Pin1);
            let second = pin2.map(|value| unblock_result(value, PinManageSlot::Pin2));
            let message = second.as_ref().map_or_else(
                || first.message.clone(),
                |value| format!("{} {}", first.message, value.message),
            );
            let attempts_remaining = first
                .attempts_remaining
                .or_else(|| second.as_ref().and_then(|value| value.attempts_remaining));
            let status_word = first
                .status_word
                .or_else(|| second.as_ref().and_then(|value| value.status_word));
            MutationResult {
                succeeded: false,
                outcome: "activation_incomplete",
                message,
                attempts_remaining,
                status_word,
            }
        }
        (None, pin2) => {
            let second = pin2.map(|value| unblock_result(value, PinManageSlot::Pin2));
            MutationResult {
                succeeded: false,
                outcome: "activation_incomplete",
                message: second.as_ref().map_or_else(
                    || "The card did not accept the activation request.".to_owned(),
                    |value| value.message.clone(),
                ),
                attempts_remaining: second.as_ref().and_then(|value| value.attempts_remaining),
                status_word: second.as_ref().and_then(|value| value.status_word),
            }
        }
    }
}

fn parse_slot(slot: u8) -> Result<PinManageSlot, ApiFailure> {
    match slot {
        PIN1_SLOT => Ok(PinManageSlot::Pin1),
        PIN2_SLOT => Ok(PinManageSlot::Pin2),
        _ => Err(ApiFailure::new(
            "invalid_slot",
            "The PIN slot must be PIN1 or PIN2.",
        )),
    }
}

fn pin_role_error(error: impl core::fmt::Display) -> ApiFailure {
    ApiFailure::new("invalid_secret_shape", error.to_string())
}

/// Copy a new PIN and its confirmation, or `None` when both are empty:
/// the activation form asks only for the PINs that await activation.
///
/// # Safety
///
/// Each non-null pointer must address its accompanying number of
/// readable bytes for the duration of the call.
unsafe fn copy_optional_credential_pair<T, F>(
    (pin, pin_length): (*const u8, usize),
    (confirmation, confirmation_length): (*const u8, usize),
    pin_label: &'static str,
    confirmation_label: &'static str,
    reconstruct: F,
) -> Result<Option<T>, ApiFailure>
where
    F: Fn(UnvalidatedSecret) -> Result<T, CredentialInputError>,
{
    if pin_length == 0 && confirmation_length == 0 {
        return Ok(None);
    }
    // SAFETY: copy_confirmed_credential validates pointers and bounds before reading.
    let pin = unsafe {
        copy_confirmed_credential(
            (pin, pin_length),
            (confirmation, confirmation_length),
            pin_label,
            confirmation_label,
            reconstruct,
        )
    }?;
    Ok(Some(pin))
}

unsafe fn copy_confirmed_credential<T, F>(
    (pin, pin_length): (*const u8, usize),
    (confirmation, confirmation_length): (*const u8, usize),
    pin_label: &'static str,
    confirmation_label: &'static str,
    reconstruct: F,
) -> Result<T, ApiFailure>
where
    F: Fn(UnvalidatedSecret) -> Result<T, CredentialInputError>,
{
    // SAFETY: copy_bytes validates null, length, and the public maximum before reading.
    let pin_bytes =
        Zeroizing::new(unsafe { copy_bytes(pin, pin_length, MAX_SECRET_BYTES, pin_label) }?);
    let value = reconstruct(UnvalidatedSecret::from_owned_bytes(pin_bytes.to_vec()))
        .map_err(pin_role_error)?;
    // SAFETY: As above.
    let confirmation_bytes = Zeroizing::new(unsafe {
        copy_bytes(
            confirmation,
            confirmation_length,
            MAX_SECRET_BYTES,
            confirmation_label,
        )
    }?);
    let _confirm = reconstruct(UnvalidatedSecret::from_owned_bytes(
        confirmation_bytes.to_vec(),
    ))
    .map_err(pin_role_error)?;
    if pin_bytes.as_slice() != confirmation_bytes.as_slice() {
        return Err(ApiFailure::new(
            "confirmation_mismatch",
            "The new PIN and its confirmation do not match.",
        ));
    }
    Ok(value)
}

unsafe fn copy_credential<T, F>(
    input: *const u8,
    length: usize,
    label: &'static str,
    reconstruct: F,
) -> Result<T, ApiFailure>
where
    F: FnOnce(UnvalidatedSecret) -> Result<T, CredentialInputError>,
{
    // SAFETY: copy_bytes validates null, length, and the public maximum before
    // creating the temporary slice.
    let bytes = unsafe { copy_bytes(input, length, MAX_SECRET_BYTES, label) }?;
    reconstruct(UnvalidatedSecret::from_owned_bytes(bytes)).map_err(pin_role_error)
}

unsafe fn copy_activation_input(
    input: *const u8,
    length: usize,
    label: &'static str,
) -> Result<ActivationInput, ApiFailure> {
    // SAFETY: copy_bytes validates null, length, and the public maximum before reading.
    let bytes = unsafe { copy_bytes(input, length, MAX_SECRET_BYTES, label) }?;
    ActivationInput::new(bytes).map_err(pin_role_error)
}

/// The PIN 2 of a signing, copied once into the signing service's
/// zeroizing type.
unsafe fn copy_signing_pin(
    input: *const u8,
    length: usize,
) -> Result<refineid_doc_sign::pin::PinBytes, ApiFailure> {
    // SAFETY: copy_bytes validates null, length, and the public maximum before
    // creating the temporary slice.
    let bytes = unsafe { copy_bytes(input, length, MAX_SECRET_BYTES, "PIN") }?;
    refineid_doc_sign::pin::PinBytes::new(bytes).map_err(pin_role_error)
}

unsafe fn copy_utf8(
    input: *const u8,
    length: usize,
    maximum: usize,
    label: &'static str,
) -> Result<String, ApiFailure> {
    // SAFETY: copy_bytes validates the pointer and bound before reading.
    let bytes = unsafe { copy_bytes(input, length, maximum, label) }?;
    String::from_utf8(bytes)
        .map_err(|_| ApiFailure::new("invalid_utf8", format!("{label} was not valid UTF-8")))
}

unsafe fn copy_bytes(
    input: *const u8,
    length: usize,
    maximum: usize,
    label: &'static str,
) -> Result<Vec<u8>, ApiFailure> {
    if length == 0 {
        return Err(ApiFailure::new(
            "empty_input",
            format!("{label} must not be empty"),
        ));
    }
    if length > maximum {
        return Err(ApiFailure::new(
            "input_too_long",
            format!("{label} exceeds the accepted length"),
        ));
    }
    if input.is_null() {
        return Err(ApiFailure::new(
            "null_input",
            format!("{label} pointer was null"),
        ));
    }
    // SAFETY: The caller's C ABI obligation is that input points to at least
    // length readable bytes. The checks above reject null and cap length before
    // the slice is formed; to_vec immediately detaches it from caller memory.
    Ok(unsafe { core::slice::from_raw_parts(input, length) }.to_vec())
}

fn reply_json<T, F>(operation: F) -> *mut c_char
where
    T: Serialize,
    F: FnOnce() -> Result<T, ApiFailure>,
{
    let result = catch_unwind(AssertUnwindSafe(operation));
    let json = match result {
        Ok(Ok(data)) => serialize_envelope(&ApiEnvelope {
            ok: true,
            data: Some(&data),
            error: None,
        }),
        Ok(Err(error)) => {
            refineid_dev_errors::report!(CardService, "card service call failed", name error.code);
            serialize_envelope::<T>(&ApiEnvelope {
                ok: false,
                data: None,
                error: Some(ApiError {
                    code: error.code,
                    message: &error.message,
                }),
            })
        }
        Err(_) => {
            refineid_dev_errors::report!(CardService, "card service call failed", "panic");
            serialize_envelope::<T>(&ApiEnvelope {
                ok: false,
                data: None,
                error: Some(ApiError {
                    code: "internal_panic",
                    message: "The native card service stopped unexpectedly.",
                }),
            })
        }
    };
    CString::new(json).map_or(core::ptr::null_mut(), CString::into_raw)
}

fn serialize_envelope<T: Serialize>(envelope: &ApiEnvelope<'_, T>) -> String {
    serde_json::to_string(envelope).unwrap_or_else(|_| {
        "{\"ok\":false,\"data\":null,\"error\":{\"code\":\"serialization_failed\",\"message\":\"The native response could not be encoded.\"}}".to_owned()
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "test fixtures are constructed to be infallible"
)]
mod tests {
    use super::{
        FORMAT_ASICE, FORMAT_PADES, PIN1_SLOT, PIN2_SLOT, is_pdf, parse_format, parse_slot,
    };
    use refineid_card_manager_core::card_pin::PinManageSlot;
    use refineid_doc_sign::document::Format;
    use std::path::Path;

    /// Wire value outside the defined PIN slot range (`1..=2`).
    const INVALID_SLOT: u8 = 3;
    /// Wire value outside the defined document format range (`1..=2`).
    const INVALID_FORMAT: u8 = 3;

    #[test]
    fn slot_values_are_closed() {
        assert_eq!(parse_slot(PIN1_SLOT).ok(), Some(PinManageSlot::Pin1));
        assert_eq!(parse_slot(PIN2_SLOT).ok(), Some(PinManageSlot::Pin2));
        assert!(parse_slot(0).is_err());
        assert!(parse_slot(INVALID_SLOT).is_err());
    }

    #[test]
    fn format_values_are_closed() {
        assert_eq!(parse_format(FORMAT_PADES).ok(), Some(Format::Pades));
        assert_eq!(parse_format(FORMAT_ASICE).ok(), Some(Format::AsicECades));
        assert!(parse_format(0).is_err());
        assert!(parse_format(INVALID_FORMAT).is_err());
    }

    #[test]
    fn a_pdf_is_known_by_its_extension_in_any_case() {
        assert!(is_pdf(Path::new("CONTRACT.PDF")));
        assert!(is_pdf(Path::new("contract.pdf")));
        assert!(!is_pdf(Path::new("notes.txt")));
    }
}
