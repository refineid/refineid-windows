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

//! UI-toolkit-independent card-management facade.

use refineid_apdu::Aid;
use refineid_atr::fineid::FineidCardModel;
use refineid_auth::{
    ActivationScheme, CardPinLengths, PinChangeRecord, PinManageOps as _, PinOps as _,
    PinReferenceScheme, PinSlot, PinStatus,
};
use refineid_cms::x509::OwnedCert;
use refineid_pace::{Can, SmTransport, read_card_access, run_pace};
use refineid_pcsc::{PcscBackend, PcscError, ReaderAccessCap, ReaderBackend as _, ReaderPickError};
use refineid_pkcs15::{
    CertSlot as CoreCertSlot, PKCS15_AID, Pkcs15Ops as _, TokenSerial, render_token_serial,
};

pub use refineid_pcsc::ReaderFilter;

use crate::card_pin::{
    ActivateOptions, ActivateReport, ActivationEvidence, CardPinError, ChangePinOptions,
    ChangePinReport, PinActivation, UnblockPinOptions, UnblockPinReport,
    activation_scheme_for_card, auth_to_card_pin, probe_pin_change_record,
};
use crate::reader_pick::pick_contactless_reader;

/// Read-only state shown by the Windows settings app.
#[derive(Debug, Clone)]
pub struct CardSnapshot {
    /// Exact PC/SC reader name.
    pub reader: String,
    /// Full PKCS #15 card serial used for operation binding.
    pub serial: TokenSerial,
    /// Certificate-derived holder label.
    pub person: String,
    /// ATR-classified FINEID card model, when recognized.
    pub model: Option<FineidCardModel>,
    /// The credential-reference numbering the card answered to; the
    /// organization numbering marks an organization card, and Estonian
    /// marks an `EstEID` card.
    pub numbering: PinReferenceScheme,
    /// The card's FINEID activation scheme, or `None` on cards without
    /// FINEID factory activation (Estonian eID).
    pub scheme: Option<ActivationScheme>,
    /// Exact activation-code length for the FINEID scheme, if any.
    pub activation_code_length: Option<usize>,
    /// The PIN 1, PIN 2 and PUK lengths the card accepts, which the PIN
    /// forms take their digit limits from.
    pub lengths: CardPinLengths,
    /// What the counter-safe probes say about the card's activation, so
    /// the app opens the activation flow only on evidence that the card
    /// still waits for it.
    pub activation: ActivationEvidence,
    /// Whether PIN1 awaits its activation ([`PinActivation::judge`]).
    pub pin1_activation: PinActivation,
    /// Whether PIN2 awaits its activation.
    pub pin2_activation: PinActivation,
    /// Side-effect-free PIN1 status.
    pub pin1: Option<PinStatus>,
    /// Side-effect-free PIN2 status.
    pub pin2: Option<PinStatus>,
    /// Side-effect-free shared-PUK status.
    pub puk: Option<PinStatus>,
    /// PIN1 changed flag (FINEID S1 v4.2 §3.15.3), when the card
    /// returns it.
    pub pin1_changed: Option<bool>,
    /// PIN2 changed flag, when the card returns it.
    pub pin2_changed: Option<bool>,
}

impl CardSnapshot {
    /// Whether the card's initial PIN 2 must be changed before document
    /// signing is allowed (`EstEID` 2025 `DF 2F == 00`).
    ///
    /// Returns `false` when PIN 2 is absent or already blocked (`Locked` or
    /// zero retries remaining), because recovery takes precedence.
    #[must_use]
    pub const fn pin2_requires_change_before_signing(&self) -> bool {
        pin2_requires_change(self.numbering, self.pin2, self.pin2_changed)
    }

    /// Human-readable card model description for UI panels.
    #[must_use]
    pub fn model_label(&self) -> String {
        match (self.model, self.numbering) {
            (Some(model), _) => format!(
                "{} {} v{}",
                model.vendor().as_dvv_label(),
                model.fineid_specification(),
                model.fineid_specification_version()
            ),
            (None, PinReferenceScheme::Estonian) => "EstEID 2025".to_owned(),
            (None, PinReferenceScheme::Organizational) => "FINEID organization card".to_owned(),
            (None, PinReferenceScheme::Citizen) => "FINEID".to_owned(),
        }
    }
}

/// Read-only result of proving contactless access with the printed CAN.
#[derive(Debug, Clone)]
pub struct ContactlessSnapshot {
    /// Exact PC/SC reader name.
    pub reader: String,
    /// Complete PC/SC contactless ATR used for the pre-PACE credential lookup.
    ///
    /// This identifies a card family, not a physical card. It is kept out of
    /// the UI DTO and used only as the Windows Credential Manager key.
    pub lookup_atr: Vec<u8>,
    /// Full PKCS #15 card serial read inside secure messaging.
    pub serial: TokenSerial,
    /// Certificate-derived holder label.
    pub person: String,
    /// The credential-reference numbering the card answered to over PACE.
    pub numbering: PinReferenceScheme,
    /// Activation scheme derived from the card numbering and auth
    /// certificate validity start; `None` for Estonian eID cards.
    pub scheme: Option<ActivationScheme>,
    /// Side-effect-free PIN1 status inside secure messaging.
    pub pin1: Option<PinStatus>,
    /// Side-effect-free PIN2 status inside secure messaging.
    pub pin2: Option<PinStatus>,
    /// Side-effect-free PUK status inside secure messaging when safe to
    /// query: `None` on FINEID cards (where the PUK query can end the
    /// secure channel), probed on Estonian eID cards via Case 1 VERIFY.
    pub puk: Option<PinStatus>,
    /// `EstEID` 2025 PIN 2 changed flag (`DF 2F`) read inside secure
    /// messaging; `None` on FINEID cards.
    pub pin2_changed: Option<bool>,
}

impl ContactlessSnapshot {
    /// What the counter-safe PIN statuses say about the card's
    /// activation. The PIN changed flag is not read over contactless on
    /// FINEID cards, so each FINEID PIN is judged as a card without the
    /// flag ([`PinActivation::judge`]).
    #[must_use]
    pub const fn activation(&self) -> ActivationEvidence {
        crate::card_pin::judge_activation(self.pin1_activation(), self.pin2_activation())
    }

    /// Whether PIN1 awaits its activation.
    #[must_use]
    pub const fn pin1_activation(&self) -> PinActivation {
        match self.scheme {
            Some(scheme) => PinActivation::judge(scheme, PinChangeRecord::Unreadable, self.pin1),
            None => PinActivation::Activated,
        }
    }

    /// Whether PIN2 awaits its activation.
    #[must_use]
    pub const fn pin2_activation(&self) -> PinActivation {
        match self.scheme {
            Some(scheme) => PinActivation::judge(scheme, PinChangeRecord::Unreadable, self.pin2),
            None => PinActivation::Activated,
        }
    }

    /// Exact activation-code length for the card's FINEID scheme, if any.
    #[must_use]
    pub const fn activation_code_length(&self) -> Option<usize> {
        match self.scheme {
            Some(scheme) => Some(scheme.activation_entry_digit_count()),
            None => None,
        }
    }

    /// Whether the card's initial PIN 2 must be changed before document
    /// signing is allowed (`EstEID` 2025 `DF 2F == 00`).
    #[must_use]
    pub const fn pin2_requires_change_before_signing(&self) -> bool {
        pin2_requires_change(self.numbering, self.pin2, self.pin2_changed)
    }
}

/// Shared `EstEID` 2025 initial-PIN-2 check across contact and contactless
/// snapshots.
///
/// When `DF 2F == 00` (`pin2_changed == Some(false)`) was positively observed
/// on an Estonian eID card, only a proven blocked PIN 2 (`Locked` or `0`
/// retries, where recovery takes precedence) suppresses the change-PIN-2
/// requirement; an unreadable PIN 2 status (`None`) fails closed to `true`.
const fn pin2_requires_change(
    numbering: PinReferenceScheme,
    pin2: Option<PinStatus>,
    pin2_changed: Option<bool>,
) -> bool {
    if !matches!(numbering, PinReferenceScheme::Estonian) {
        return false;
    }
    if !matches!(pin2_changed, Some(false)) {
        return false;
    }
    match pin2 {
        Some(PinStatus::Locked) => false,
        Some(PinStatus::Remaining(retries)) => retries.get() > 0,
        Some(PinStatus::Verified | PinStatus::NoInfo | PinStatus::Other(_)) | None => true,
    }
}

/// The contactless ATR of the card on a slot that answers over contactless.
///
/// It is the key the card family's stored CAN is kept under; `None` when
/// no such slot holds a card. The contact inspection finds no FINEID card
/// on such a slot, as the card gives nothing without PACE.
///
/// # Errors
/// PC/SC failures other than there being no such reader or card.
pub fn contactless_lookup_atr(
    reader_filter: Option<&ReaderFilter>,
) -> Result<Option<Vec<u8>>, CardPinError> {
    let backend = PcscBackend;
    let reader_id = match pick_contactless_reader(&backend, reader_filter) {
        Ok(reader_id) => reader_id,
        Err(
            ReaderPickError::NoReaders
            | ReaderPickError::NoCardPresent
            | ReaderPickError::NoFineidCard { .. },
        ) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let transport = backend.open_exclusive(&reader_id, ReaderAccessCap::Read)?;
    let atr = transport
        .atr()
        .map_err(|error| CardPinError::Transport(format!("contactless ATR failed: {error}")))?;
    Ok(Some(atr.to_wire_bytes()))
}

/// Enumerate readers that currently report a card.
///
/// # Errors
/// Returns PC/SC context or enumeration failures.
pub fn present_readers() -> Result<Vec<String>, PcscError> {
    let mut readers = PcscBackend
        .enumerate()?
        .into_iter()
        .filter(|reader| reader.card_present)
        .map(|reader| reader.id.as_str().to_owned())
        .collect::<Vec<_>>();
    readers.sort_unstable();
    Ok(readers)
}

/// Inspect one FINEID card without sending credential-bearing commands.
///
/// # Errors
/// Returns reader, card-classification, card-serial, certificate, or PC/SC failures.
pub fn inspect(reader_filter: Option<&ReaderFilter>) -> Result<CardSnapshot, CardPinError> {
    inspected(reader_filter).inspect_err(|error| {
        refineid_dev_errors::report!(CardService, "card inspection failed", error);
    })
}

fn inspected(reader_filter: Option<&ReaderFilter>) -> Result<CardSnapshot, CardPinError> {
    let context = crate::card_pin::classify_card_for_activation(PcscBackend, reader_filter)?;
    let mut transport = PcscBackend.open_exclusive(&context.reader_id, ReaderAccessCap::Read)?;
    transport
        .select_pkcs15_application()
        .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
    crate::card_pin::re_verify_session(&mut transport, &context.bound_serial)?;
    let numbering = context.numbering;
    let scheme = context.scheme;
    let lengths = lengths_or_scheme_bounds(
        transport.read_card_pin_lengths_with_scheme(numbering),
        numbering,
    );
    let pin1 = transport
        .pin_status_with_scheme(numbering, PinSlot::Pin1)
        .ok();
    let puk = transport.probe_puk_status_with_scheme(numbering).ok();
    let pin1_record = probe_pin_change_record(&mut transport, numbering, PinSlot::Pin1);
    let (pin2, pin2_record) = if numbering == PinReferenceScheme::Estonian
        && matches!(
            context.qualified_application,
            crate::card_pin::QualifiedApplication::Absent
        ) {
        (None, PinChangeRecord::Unreadable)
    } else if crate::card_pin::select_qualified_application_for_pin2(
        &mut transport,
        numbering,
        &context.qualified_application,
    )
    .is_ok()
    {
        let pin2_status = transport
            .pin_status_with_scheme(numbering, PinSlot::Pin2)
            .ok();
        let pin2_rec = probe_pin_change_record(&mut transport, numbering, PinSlot::Pin2);
        let _ = crate::card_pin::restore_pkcs15_after_qualified_application(
            &mut transport,
            numbering,
            &context.qualified_application,
        );
        (pin2_status, pin2_rec)
    } else {
        (None, PinChangeRecord::Unreadable)
    };
    let pin1_changed = pin_change_record_flag(pin1_record);
    let pin2_changed = pin_change_record_flag(pin2_record);
    let activation_code_length = context.expected_activation_pin_length();
    let pin1_activation = scheme.map_or(PinActivation::Activated, |activation_scheme| {
        PinActivation::judge(activation_scheme, pin1_record, pin1)
    });
    let pin2_activation = scheme.map_or(PinActivation::Activated, |activation_scheme| {
        PinActivation::judge(activation_scheme, pin2_record, pin2)
    });
    let activation = crate::card_pin::judge_activation(pin1_activation, pin2_activation);

    Ok(CardSnapshot {
        reader: context.reader_id.as_str().to_owned(),
        serial: context.bound_serial,
        person: context.identity.holder_line(),
        model: context.model,
        numbering,
        scheme,
        activation_code_length,
        lengths,
        activation,
        pin1_activation,
        pin2_activation,
        pin1,
        pin2,
        puk,
        pin1_changed,
        pin2_changed,
    })
}

/// Project a card's [`PinChangeRecord`] into the UI's optional boolean.
const fn pin_change_record_flag(record: PinChangeRecord) -> Option<bool> {
    match record {
        PinChangeRecord::Changed => Some(true),
        PinChangeRecord::Unchanged => Some(false),
        PinChangeRecord::Unreadable => None,
    }
}

/// The lengths `read` gave, or the profile fallback bounds of `numbering` when
/// the read failed: the Card page still shows what did read, and PIN entry
/// takes the scheme's bounds, as for a card that lists none.
fn lengths_or_scheme_bounds<E: core::fmt::Debug + core::fmt::Display>(
    read: Result<CardPinLengths, E>,
    numbering: PinReferenceScheme,
) -> CardPinLengths {
    read.unwrap_or_else(|error| {
        refineid_dev_errors::report!(CardService, "PIN lengths not read", error);
        CardPinLengths::not_listed(numbering)
    })
}

/// Prove the contactless path using the current Apple-reference sequence:
/// SELECT MF, PACE with CAN, then protected PKCS #15 reads.
///
/// No PIN, PUK, activation, or PIN-changing command is sent. The supplied
/// CAN is consumed by PACE and does not enter logs or the returned snapshot.
///
/// # Errors
/// Returns reader, PACE, secure-messaging, card-serial, certificate, or PC/SC
/// failures.
pub fn inspect_contactless(
    reader_filter: Option<&ReaderFilter>,
    can: &Can,
) -> Result<ContactlessSnapshot, CardPinError> {
    inspected_contactless(reader_filter, can).inspect_err(|error| {
        refineid_dev_errors::report!(CardService, "contactless inspection failed", error);
    })
}

fn read_protected_auth_cert(
    transport: &mut SmTransport<refineid_pcsc::PcscCard, refineid_pace::OpenedByCan>,
    numbering: PinReferenceScheme,
) -> Result<Vec<u8>, CardPinError> {
    if numbering == PinReferenceScheme::Estonian {
        // Stay inside PKCS15_AID under PACE: selecting MF or EF.DIR would
        // break the active secure-messaging channel.
        let standard_aid = Aid::from_slice(PKCS15_AID).map_err(|error| {
            CardPinError::Transport(format!("standard PKCS#15 AID invalid: {error}"))
        })?;
        let profile = transport
            .discover_authentication_profile(&standard_aid)
            .map_err(|error| {
                CardPinError::Transport(format!("protected auth cert discovery: {error}"))
            })?;
        return transport
            .read_certificate_at(profile.auth_cert_path())
            .map(|cert| cert.as_bytes().to_vec())
            .map_err(|error| {
                CardPinError::Transport(format!("protected auth cert read: {error}"))
            });
    }
    transport
        .read_certificate(CoreCertSlot::Authentication)
        .map(|cert| cert.as_bytes().to_vec())
        .map_err(|error| CardPinError::Transport(format!("protected auth cert read: {error}")))
}

fn inspected_contactless(
    reader_filter: Option<&ReaderFilter>,
    can: &Can,
) -> Result<ContactlessSnapshot, CardPinError> {
    let reader_id = pick_contactless_reader(&PcscBackend, reader_filter)?;
    let mut transport = PcscBackend
        .open_exclusive(&reader_id, ReaderAccessCap::Read)
        .map_err(|error| CardPinError::Transport(format!("open contactless reader: {error}")))?;
    let lookup_atr = transport
        .atr()
        .map_err(|error| CardPinError::Transport(format!("contactless ATR failed: {error}")))?
        .to_wire_bytes();

    let pace_session = open_contactless_pace(&mut transport, can)?;
    let mut transport = SmTransport::new(transport, pace_session);

    let result = (|| {
        transport
            .select_pkcs15_application()
            .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
        let token = transport.read_token_info().map_err(|error| {
            CardPinError::Transport(format!("protected EF.TokenInfo read: {error}"))
        })?;
        let serial = token
            .serial_number_hex()
            .cloned()
            .map(render_token_serial)
            .ok_or_else(|| CardPinError::CardSerialUnavailable {
                description: "protected EF.TokenInfo did not publish a card serial".to_owned(),
            })?;

        transport
            .select_pkcs15_application()
            .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
        let numbering = transport
            .resolve_pin_reference_scheme()
            .map_err(auth_to_card_pin)?;

        let auth_der = read_protected_auth_cert(&mut transport, numbering)?;
        let cert_owned = OwnedCert::from_der(&auth_der).map_err(|error| {
            CardPinError::Transport(format!("protected auth cert parse: {error}"))
        })?;
        let cert = cert_owned.view();
        let scheme = match numbering {
            PinReferenceScheme::Estonian => None,
            PinReferenceScheme::Organizational => {
                Some(activation_scheme_for_card(numbering, None).ok_or_else(|| {
                    CardPinError::Transport(
                        "protected organization activation scheme unavailable".to_owned(),
                    )
                })?)
            }
            PinReferenceScheme::Citizen => Some(
                activation_scheme_for_card(numbering, Some(cert.not_before)).ok_or_else(|| {
                    CardPinError::Transport(
                        "protected auth cert validity start could not be converted".to_owned(),
                    )
                })?,
            ),
        };
        let person = cert.subject.subject_identity().holder_line();

        transport
            .select_pkcs15_application()
            .map_err(|error| CardPinError::Pkcs15Select(format!("{error}")))?;
        let pin1 = transport
            .pin_status_with_scheme(numbering, PinSlot::Pin1)
            .ok();
        let pin2 = transport
            .pin_status_with_scheme(numbering, PinSlot::Pin2)
            .ok();
        let (puk, pin2_changed) = if numbering == PinReferenceScheme::Estonian {
            let puk = transport.probe_puk_status_with_scheme(numbering).ok();
            let pin2_record = probe_pin_change_record(&mut transport, numbering, PinSlot::Pin2);
            (puk, pin_change_record_flag(pin2_record))
        } else {
            (None, None)
        };

        Ok(ContactlessSnapshot {
            reader: reader_id.as_str().to_owned(),
            lookup_atr,
            serial,
            person,
            numbering,
            scheme,
            pin1,
            pin2,
            puk,
            pin2_changed,
        })
    })();

    let mut raw_transport = transport.into_inner();
    let reset_result = raw_transport.reset().map_err(|error| {
        CardPinError::Transport(format!("contactless cleanup power reset failed: {error}"))
    });
    match (result, reset_result) {
        (Err(error), _) => Err(error),
        (Ok(snapshot), Ok(())) => Ok(snapshot),
        (Ok(_snapshot), Err(error)) => Err(error),
    }
}

fn open_contactless_pace(
    transport: &mut refineid_pcsc::PcscCard,
    can: &Can,
) -> Result<refineid_pace::PaceSession<refineid_pace::OpenedByCan>, CardPinError> {
    // RefineID-Apple deliberately attempts both proven SELECT MF variants
    // before PACE and still lets EF.CardAccess / MSE:Set AT be the authority
    // if a reader rejects the plain selection.
    let _master_file_selection = transport.select_mf();
    let card_access = match read_card_access(transport) {
        Ok(card_access) => card_access,
        Err(error) => {
            let read_error =
                CardPinError::Transport(format!("contactless EF.CardAccess read failed: {error}"));
            transport.reset().map_err(|reset_error| {
                CardPinError::Transport(format!(
                    "contactless EF.CardAccess read failed: {error}; card power reset failed: {reset_error}"
                ))
            })?;
            return Err(read_error);
        }
    };
    match run_pace(transport, &card_access, can) {
        Ok(session) => Ok(session),
        Err(error) => {
            let pace_error = CardPinError::AccessNumberRejected(format!("{error}"));
            transport.reset().map_err(|reset_error| {
                CardPinError::Transport(format!(
                    "contactless PACE failed: {error}; card power reset failed: {reset_error}"
                ))
            })?;
            Err(pace_error)
        }
    }
}

/// Activate the card after binding the action to the displayed serial.
///
/// # Errors
/// Returns card-serial, card-swap, policy, PC/SC, or activation failures.
pub fn activate(
    expected_serial: &TokenSerial,
    reader_filter: Option<&ReaderFilter>,
    options: ActivateOptions,
) -> Result<ActivateReport, CardPinError> {
    activated(expected_serial, reader_filter, options)
        .inspect_err(|error| refineid_dev_errors::report!(CardService, "activation failed", error))
}

fn activated(
    expected_serial: &TokenSerial,
    reader_filter: Option<&ReaderFilter>,
    options: ActivateOptions,
) -> Result<ActivateReport, CardPinError> {
    let context = crate::card_pin::classify_card_for_activation(PcscBackend, reader_filter)?;
    ensure_serial(expected_serial, &context.bound_serial)?;
    crate::card_pin::activate_first(PcscBackend, context, options)
}

/// Change PIN1 or PIN2 on the card currently shown by the UI.
///
/// # Errors
/// Returns card-serial, card-swap, retry-floor, policy, PC/SC, or card failures.
pub fn change_pin(
    expected_serial: &TokenSerial,
    options: ChangePinOptions,
) -> Result<ChangePinReport, CardPinError> {
    changed_pin(expected_serial, options)
        .inspect_err(|error| refineid_dev_errors::report!(CardService, "PIN change failed", error))
}

fn changed_pin(
    expected_serial: &TokenSerial,
    options: ChangePinOptions,
) -> Result<ChangePinReport, CardPinError> {
    let reader_filter = options.reader_filter.as_deref().map(ReaderFilter::new);
    let session = crate::card_pin::establish_card_session(PcscBackend, reader_filter.as_ref())?;
    ensure_serial(expected_serial, &session.bound_serial)?;
    crate::card_pin::change_pin_first(PcscBackend, session.into_pin_management_context(), options)
}

/// Unblock PIN1 or PIN2 with the shared recovery code.
///
/// # Errors
/// Returns card-serial, card-swap, policy, PC/SC, or recovery failures.
pub fn unblock_pin(
    expected_serial: &TokenSerial,
    options: UnblockPinOptions,
) -> Result<UnblockPinReport, CardPinError> {
    unblocked_pin(expected_serial, options)
        .inspect_err(|error| refineid_dev_errors::report!(CardService, "PIN unblock failed", error))
}

fn unblocked_pin(
    expected_serial: &TokenSerial,
    options: UnblockPinOptions,
) -> Result<UnblockPinReport, CardPinError> {
    let reader_filter = options.reader_filter.as_deref().map(ReaderFilter::new);
    let session = crate::card_pin::establish_card_session(PcscBackend, reader_filter.as_ref())?;
    ensure_serial(expected_serial, &session.bound_serial)?;
    crate::card_pin::unblock_pin_first(PcscBackend, session.into_pin_management_context(), options)
}

fn ensure_serial(expected: &TokenSerial, live: &TokenSerial) -> Result<(), CardPinError> {
    if expected == live {
        return Ok(());
    }
    Err(CardPinError::CardSessionRevoked {
        reason: "the displayed card no longer matches the card in the reader".to_owned(),
    })
}

/// Build an exact reader filter from a UI-selected reader name.
#[must_use]
pub fn reader_filter(reader: String) -> ReaderFilter {
    ReaderFilter::new(reader)
}

#[cfg(test)]
mod tests {
    use refineid_apdu::PinRetries;
    use refineid_auth::{CardPinLengths, PinReferenceScheme, PinStatus};
    use refineid_pkcs15::TokenSerial;

    use super::{ensure_serial, lengths_or_scheme_bounds, pin2_requires_change};

    /// Pristine `EstEID` 2025 retry counter (`3`).
    const ESTONIAN_RETRIES: u8 = 3;
    /// Zero retries remaining (`63C0`).
    const ZERO_RETRIES: u8 = 0;
    /// Minimum `EstEID` 2025 Signature PIN 2 length (`5` digits).
    const ESTONIAN_PIN2_MIN: usize = 5;
    /// Maximum PIN / PUK digit length (`12` digits).
    const PIN_MAX: usize = 12;
    /// Minimum PUK digit length (`8` digits).
    const PUK_MIN: usize = 8;

    #[test]
    fn lengths_that_do_not_read_take_the_scheme_bounds() {
        for numbering in [
            PinReferenceScheme::Citizen,
            PinReferenceScheme::Organizational,
            PinReferenceScheme::Estonian,
        ] {
            let failed: Result<CardPinLengths, &str> = Err("synthetic transport failure");
            assert_eq!(
                lengths_or_scheme_bounds(failed, numbering),
                CardPinLengths::not_listed(numbering)
            );
            let read: Result<CardPinLengths, &str> = Ok(CardPinLengths::not_listed(numbering));
            assert_eq!(
                lengths_or_scheme_bounds(read, numbering),
                CardPinLengths::not_listed(numbering)
            );
        }
        let estonian =
            lengths_or_scheme_bounds::<&str>(Err("unreadable"), PinReferenceScheme::Estonian);
        let pin2_range = estonian.pin2().accepted().expect("EstEID PIN 2 fallback");
        assert_eq!(pin2_range.min(), ESTONIAN_PIN2_MIN);
        assert_eq!(pin2_range.max(), PIN_MAX);
        let puk_range = estonian.puk().accepted().expect("EstEID PUK fallback");
        assert_eq!(puk_range.min(), PUK_MIN);
        assert_eq!(puk_range.max(), PIN_MAX);
    }

    #[test]
    fn estonian_unchanged_pin2_requires_change_only_when_unblocked() {
        let ready = PinStatus::Remaining(
            PinRetries::from_nibble(ESTONIAN_RETRIES).expect("valid retry count"),
        );
        let zero =
            PinStatus::Remaining(PinRetries::from_nibble(ZERO_RETRIES).expect("valid retry count"));
        assert!(pin2_requires_change(
            PinReferenceScheme::Estonian,
            Some(ready),
            Some(false)
        ));
        assert!(!pin2_requires_change(
            PinReferenceScheme::Estonian,
            Some(ready),
            Some(true)
        ));
        assert!(!pin2_requires_change(
            PinReferenceScheme::Estonian,
            Some(ready),
            None
        ));
        assert!(pin2_requires_change(
            PinReferenceScheme::Estonian,
            None,
            Some(false)
        ));
        assert!(!pin2_requires_change(
            PinReferenceScheme::Estonian,
            Some(PinStatus::Locked),
            Some(false)
        ));
        assert!(!pin2_requires_change(
            PinReferenceScheme::Estonian,
            Some(zero),
            Some(false)
        ));
        assert!(!pin2_requires_change(
            PinReferenceScheme::Citizen,
            Some(ready),
            Some(false)
        ));
        assert!(!pin2_requires_change(
            PinReferenceScheme::Organizational,
            Some(ready),
            Some(false)
        ));
    }

    #[test]
    fn serial_match_is_accepted() {
        let serial = TokenSerial::new("same-card".to_owned());
        assert!(ensure_serial(&serial, &serial).is_ok());
    }

    #[test]
    fn serial_mismatch_is_refused() {
        let expected = TokenSerial::new("displayed-card".to_owned());
        let live = TokenSerial::new("different-card".to_owned());
        assert!(ensure_serial(&expected, &live).is_err());
    }
}
