// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
//! Signing one document: with the card in a reader attached to this
//! computer under the PIN 2 the user typed, or, when no reader holds a
//! card, on the paired phone, which asks for PIN 2 itself.
//!
//! Both paths are core's: `service::reader::sign` drives the card
//! session, `remote::sign_on_phone` the phone through [`crate::phone`],
//! and both finish the document the same way: a signature timestamp
//! from the default authority, the chain and revocation material, an
//! archive timestamp, and for a PDF the round verification seal in the
//! user's interface language. The output is created beside the input
//! under core's signed-document name, which carries the signature's
//! best signature time; an existing file is never replaced.

use core::fmt;
use std::path::PathBuf;

use refineid_doc_sign::cades::SigningTime;
use refineid_doc_sign::document::Format;
use refineid_doc_sign::identity::TokenSerial;
use refineid_doc_sign::pades::{SignatureMetadata, StampLanguage, VisibleSignature};
use refineid_doc_sign::pin::{PinBytes, PinEntryError, PromptedPin};
use refineid_doc_sign::remote::PhoneSignOptions;
pub use refineid_doc_sign::service::reader::ReaderSignError;
use refineid_doc_sign::service::reader::SignOptions;
use refineid_doc_sign::service::{
    DEFAULT_TIMESTAMP_AUTHORITY, DocumentRequest, SignErrorKind, SignOutput, SignReport, SignSlot,
    SigningBuild,
};
use refineid_doc_sign::signed_name::PendingSignedName;
use refineid_doc_sign::x509::DateTime;
use refineid_pace::Can;
use refineid_pcsc::PcscBackend;

use crate::phone::{PhoneSignFailure, SigningSource};

/// One signing request, as the user asked for it: a single document or an
/// `ASiC-E` container holding `input` plus `additional_inputs`.
#[derive(Debug)]
pub struct DocumentSignRequest {
    /// The primary file to sign.
    pub input: PathBuf,
    /// Additional files packaged into the same `ASiC-E` container (`PAdES`
    /// signs one PDF per request).
    pub additional_inputs: Vec<PathBuf>,
    /// The signed PDF with its seal, or an `ASiC-E` container.
    pub format: Format,
    /// The reason recorded in a PDF signature, when the user gave one.
    pub reason: Option<String>,
    /// The language of the seal on a PDF: the user's interface language.
    pub stamp_language: StampLanguage,
    /// Exact PC/SC reader filter when targeting a specific local reader.
    pub reader_filter: Option<String>,
    /// Stored or prompted CAN for contactless PACE signing.
    pub can: Option<Can>,
    /// Card serial displayed to the user, enforced before and inside the PIN
    /// transaction to prevent card-swap signing.
    pub expected_serial: Option<TokenSerial>,
}

/// Why the document was not signed, by the device that was to sign it.
#[derive(Debug)]
pub enum DocumentSignError {
    /// The card in this computer's reader did not sign.
    Reader(ReaderSignError),
    /// The paired phone did not sign.
    Phone(PhoneSignFailure),
    /// A request carried local card binding (`reader_filter` or
    /// `expected_serial`) while targeting the paired phone.
    LocalBindingOnPhone,
}

impl fmt::Display for DocumentSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reader(error) => write!(f, "{error}"),
            Self::Phone(failure) => write!(f, "{failure}"),
            Self::LocalBindingOnPhone => {
                f.write_str("local reader or card serial binding cannot be used with phone signing")
            }
        }
    }
}

impl core::error::Error for DocumentSignError {}

/// The signature the apps ask for.
///
/// Timestamped by the default authority, with validation material, an
/// archive timestamp for every format (level LTA, the only level a
/// release build writes), and for a PDF the verification seal in
/// `stamp_language`. `signer_anchors` are what
/// [`crate::signer_anchors`] found on this computer; core refuses a
/// long-term request that names none.
///
/// The request carries [`SigningBuild::THIS`]: a release build refuses
/// a signature whose level cannot be reached and writes nothing; a
/// development build writes the level it reached under a
/// `-dev-<level>` name and says why in
/// [`SignReport::below_requested_level`].
#[must_use]
pub fn document_request(
    format: Format,
    reason: Option<String>,
    stamp_language: StampLanguage,
    signing_time: SigningTime,
    signer_anchors: Vec<Vec<u8>>,
) -> DocumentRequest {
    DocumentRequest {
        format,
        additional_inputs: Vec::new(),
        signing_time,
        metadata: SignatureMetadata {
            reason,
            visible_signature: (format == Format::Pades)
                .then(|| VisibleSignature::verification(stamp_language)),
            ..SignatureMetadata::default()
        },
        archive: true,
        long_term: true,
        signer_anchors,
        timestamp_authorities: vec![DEFAULT_TIMESTAMP_AUTHORITY.to_owned()],
        timestamp_credentials: None,
        build: SigningBuild::THIS,
    }
}

/// The claimed signing time: `now`, to the second.
#[must_use]
pub fn signing_time_at(now: DateTime) -> SigningTime {
    SigningTime {
        year: now.year(),
        month: now.month(),
        day: now.day(),
        hour: now.hour(),
        minute: now.minutes(),
        second: now.seconds(),
    }
}

/// Sign `request` on `source`. The reader path presents `pin` to the
/// card once it is in hand and its retry counter is served; the phone
/// path takes no PIN here, the phone asks for PIN 2 on its own screen.
///
/// # Errors
/// [`DocumentSignError`] from the device that was to sign: the reader,
/// the card, the PIN, the phone, or the document's own failure.
#[expect(
    clippy::result_large_err,
    reason = "core's sign error carries its cause; a failed signing is rare and short-lived"
)]
pub fn sign(
    source: SigningSource,
    request: DocumentSignRequest,
    pin: Option<PinBytes>,
) -> Result<SignReport, DocumentSignError> {
    let outcome = sign_unreported(source, request, pin);
    if let Err(error) = &outcome {
        refineid_dev_errors::report!(DocumentSigning, "document not signed", error);
    }
    outcome
}

/// [`sign`], unreported.
#[expect(
    clippy::result_large_err,
    reason = "core's sign error carries its cause; a failed signing is rare and short-lived"
)]
fn sign_unreported(
    source: SigningSource,
    request: DocumentSignRequest,
    mut pin: Option<PinBytes>,
) -> Result<SignReport, DocumentSignError> {
    crate::http::install();
    let now = refineid_doc_sign::now_date_time();
    let mut all_inputs = Vec::with_capacity(1 + request.additional_inputs.len());
    all_inputs.push(request.input.clone());
    all_inputs.extend(request.additional_inputs.iter().cloned());
    let output = SignOutput::SignedName(PendingSignedName::new(all_inputs, request.format, now));
    let anchors = match source {
        SigningSource::Phone(_) => crate::signer_anchors::for_phone(now),
        SigningSource::Reader => crate::signer_anchors::for_card(now),
    };
    let mut document = document_request(
        request.format,
        request.reason,
        request.stamp_language,
        signing_time_at(now),
        anchors.ders,
    );
    document.additional_inputs = request.additional_inputs;
    match source {
        SigningSource::Phone(pair_id) => {
            // The phone takes PIN 2 itself; a PIN typed here is dropped
            // unused and zeroized. Reject explicit local-reader/serial
            // binding so a local card request can never silently fall
            // through to the paired phone.
            drop(pin);
            drop(request.can);
            if request.reader_filter.is_some() || request.expected_serial.is_some() {
                return Err(DocumentSignError::LocalBindingOnPhone);
            }
            let mut outcomes = crate::phone::sign(
                pair_id,
                vec![PhoneSignOptions {
                    input: request.input,
                    output,
                    document,
                }],
            )
            .map_err(DocumentSignError::Phone)?;
            outcomes
                .pop()
                .unwrap_or(Err(SignErrorKind::NoDocuments))
                .map_err(|kind| DocumentSignError::Phone(PhoneSignFailure { kind, cause: None }))
        }
        SigningSource::Reader => {
            let mut source =
                PromptedPin::new(move |_role| pin.take().ok_or(PinEntryError::Unavailable));
            refineid_doc_sign::service::reader::sign(
                &PcscBackend,
                SignOptions {
                    input: request.input,
                    output,
                    slot: SignSlot::Qualified,
                    save_cert: None,
                    reader_filter: request.reader_filter,
                    can: request.can,
                    expected_serial: request.expected_serial,
                    document: Some(document),
                },
                &mut source,
            )
            .map_err(DocumentSignError::Reader)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Windows language identifier of Finnish (Finland), winnt.h.
    const FINNISH_FINLAND: u16 = 0x040b;
    /// The Windows language identifier of Estonian (Estonia), winnt.h.
    const ESTONIAN_ESTONIA: u16 = 0x0425;
    /// The Windows language identifier of German (Germany), winnt.h.
    const GERMAN_GERMANY: u16 = 0x0407;
    /// An anchor the request carries unread.
    const ANCHOR: &[u8] = b"synthetic anchor";
    /// A claimed signing time.
    const SIGNING_TIME: SigningTime = SigningTime {
        year: 2026,
        month: 6,
        day: 15,
        hour: 12,
        minute: 30,
        second: 45,
    };

    #[test]
    fn the_request_is_timestamped_archived_and_sealed() {
        let pdf = document_request(
            Format::Pades,
            None,
            StampLanguage::for_windows_language(FINNISH_FINLAND),
            SIGNING_TIME,
            vec![ANCHOR.to_vec()],
        );
        assert_eq!(
            pdf.timestamp_authorities,
            vec![DEFAULT_TIMESTAMP_AUTHORITY.to_owned()]
        );
        assert!(pdf.archive);
        assert!(pdf.long_term);
        assert_eq!(
            pdf.metadata.visible_signature,
            Some(VisibleSignature::verification(StampLanguage::Finnish))
        );
        assert_eq!(pdf.signing_time, SIGNING_TIME);
        assert_eq!(pdf.signer_anchors, vec![ANCHOR.to_vec()]);
        let container = document_request(
            Format::AsicECades,
            Some("review".to_owned()),
            StampLanguage::for_windows_language(GERMAN_GERMANY),
            SIGNING_TIME,
            vec![ANCHOR.to_vec()],
        );
        assert!(container.metadata.visible_signature.is_none());
        assert!(container.archive);
        assert!(container.long_term);
        assert_eq!(container.metadata.reason.as_deref(), Some("review"));
        let estonian_pdf = document_request(
            Format::Pades,
            None,
            StampLanguage::for_windows_language(ESTONIAN_ESTONIA),
            SIGNING_TIME,
            vec![ANCHOR.to_vec()],
        );
        assert_eq!(
            estonian_pdf.metadata.visible_signature,
            Some(VisibleSignature::verification(StampLanguage::Estonian))
        );
        let xades = document_request(
            Format::AsicEXades,
            None,
            StampLanguage::for_windows_language(FINNISH_FINLAND),
            SIGNING_TIME,
            vec![ANCHOR.to_vec()],
        );
        assert!(xades.archive, "ASiC-E with XAdES is archived too");
        assert!(xades.long_term);
    }

    #[test]
    fn the_request_signs_by_this_builds_rule() {
        let request = document_request(
            Format::Pades,
            None,
            StampLanguage::for_windows_language(FINNISH_FINLAND),
            SIGNING_TIME,
            vec![ANCHOR.to_vec()],
        );
        #[cfg(debug_assertions)]
        assert_eq!(request.build, SigningBuild::Development);
        #[cfg(not(debug_assertions))]
        assert_eq!(request.build, SigningBuild::Release);
    }

    #[test]
    fn the_claimed_time_is_the_clock_to_the_second() {
        let now = refineid_doc_sign::now_date_time();
        let claimed = signing_time_at(now);
        assert_eq!(claimed.year, now.year());
        assert_eq!(claimed.second, now.seconds());
    }

    #[test]
    fn phone_signing_rejects_local_card_binding() {
        const SYNTHETIC_PAIR_BYTE: u8 = 0x11;
        const PAIR_ID_LEN: usize = 16;
        let pair_id =
            refineid_rapp_core::ids::PairId::from_array([SYNTHETIC_PAIR_BYTE; PAIR_ID_LEN]);
        let request = DocumentSignRequest {
            input: PathBuf::from("sample.pdf"),
            additional_inputs: Vec::new(),
            format: Format::Pades,
            reason: None,
            stamp_language: StampLanguage::for_windows_language(FINNISH_FINLAND),
            reader_filter: None,
            can: None,
            expected_serial: Some(TokenSerial::new("synthetic-serial".to_owned())),
        };
        let error = sign_unreported(SigningSource::Phone(pair_id), request, None)
            .expect_err("expected_serial must not fall through to phone signing");
        assert!(matches!(error, DocumentSignError::LocalBindingOnPhone));
    }
}
