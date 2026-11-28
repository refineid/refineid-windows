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
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

namespace RefineID;

using System.Text.Json.Serialization;

/// <summary>The two user PINs of a FINEID card, as the native layer numbers them.</summary>
internal enum PinSlot : byte
{
    Pin1 = 1,
    Pin2 = 2,
}

/// <summary>The document formats the card signs, as the native service numbers them.</summary>
internal enum DocumentFormat : byte
{
    Pades = 1,
    AsicE = 2,
}

/// <summary>A verified container: its verdict and the report as text.</summary>
internal sealed class ContainerVerifyReport
{
    [JsonPropertyName("container")]
    public string Container { get; init; } = string.Empty;

    /// <summary>valid, indeterminate or not_valid; only valid shows as valid.</summary>
    [JsonPropertyName("verdict")]
    public string Verdict { get; init; } = string.Empty;

    [JsonPropertyName("report")]
    public string Report { get; init; } = string.Empty;
}

/// <summary>A signed document: where it was written and what signed it.</summary>
internal sealed class DocumentSignReport
{
    [JsonPropertyName("output_path")]
    public string OutputPath { get; init; } = string.Empty;

    [JsonPropertyName("output_len")]
    public long OutputLength { get; init; }

    [JsonPropertyName("signer_cn")]
    public string? SignerCommonName { get; init; }

    [JsonPropertyName("verified")]
    public bool Verified { get; init; }

    [JsonPropertyName("local_verify")]
    public string LocalVerify { get; init; } = string.Empty;

    /// <summary>Set only when a development build saved the document below the level a release build requires: the level reached and why.</summary>
    [JsonPropertyName("development_build")]
    public string? DevelopmentBuild { get; init; }
}

/// <summary>Reader list result from settings FFI.</summary>
internal sealed class ReaderList
{
    [JsonPropertyName("readers")]
    public IReadOnlyList<string> Readers { get; init; } = [];
}

/// <summary>Status of a PIN or PUK credential.</summary>
internal sealed class CredentialStatus
{
    [JsonPropertyName("state")]
    public string State { get; init; } = "unknown";

    [JsonPropertyName("attempts_remaining")]
    public byte? AttemptsRemaining { get; init; }

    [JsonPropertyName("status_word")]
    public ushort? StatusWord { get; init; }
}

/// <summary>The digit counts the card accepts for one credential.</summary>
internal sealed class LengthRange
{
    [JsonPropertyName("min")]
    public int Min { get; init; }

    [JsonPropertyName("max")]
    public int Max { get; init; }

    /// <summary>Whether an entry of this many digits is accepted.</summary>
    public bool Accepts(int digits) => digits >= this.Min && digits <= this.Max;
}

/// <summary>Which PIN task the PIN Codes page should open on.</summary>
internal enum PinCodeTask
{
    ChangePin1,
    ChangePin2,
    ResetPin1,
    ResetPin2,
}

/// <summary>Navigation payload passed from the main window to the PIN Codes page.</summary>
internal sealed class CardPageNavigation
{
    public string? Reader { get; init; }

    public LocalCardSnapshot? Snapshot { get; init; }

    public PinCodeTask? InitialTask { get; init; }
}

/// <summary>Snapshot of a local card returned by card-manager inspection.</summary>
internal sealed class LocalCardSnapshot
{
    private const byte FineidRetryLimit = 5;
    private const byte EstonianRetryLimit = 3;
    private const byte RetryFloorRefused = 1;

    [JsonPropertyName("reader")]
    public string Reader { get; init; } = string.Empty;

    [JsonPropertyName("serial")]
    public string Serial { get; init; } = string.Empty;

    [JsonPropertyName("person")]
    public string Person { get; init; } = string.Empty;

    [JsonPropertyName("model")]
    public string Model { get; init; } = string.Empty;

    /// <summary>
    /// Whether the card answered to the organization card's PIN
    /// numbering (FINEID S4-2 v4.0).
    /// </summary>
    [JsonPropertyName("organization_card")]
    public bool OrganizationCard { get; init; }

    /// <summary>Whether the card answered to Estonian eID numbering.</summary>
    [JsonPropertyName("estonian_card")]
    public bool EstonianCard { get; init; }

    /// <summary>Pristine PIN retry limit for the card's numbering (5 for FINEID, 3 for EstEID).</summary>
    [JsonPropertyName("retry_limit")]
    public byte RetryLimit { get; init; }

    [JsonPropertyName("activation_code_length")]
    public int? ActivationCodeLength { get; init; }

    /// <summary>The digit counts the card accepts for PIN 1; absent when it accepts none.</summary>
    [JsonPropertyName("pin1_lengths")]
    public LengthRange? Pin1Lengths { get; init; }

    /// <summary>The digit counts the card accepts for PIN 2; absent when it accepts none.</summary>
    [JsonPropertyName("pin2_lengths")]
    public LengthRange? Pin2Lengths { get; init; }

    /// <summary>The digit counts the card accepts for the PUK; absent when it accepts none.</summary>
    [JsonPropertyName("puk_lengths")]
    public LengthRange? PukLengths { get; init; }

    /// <summary>
    /// What the card service's counter-safe probes say about activation:
    /// the card still waits for it, or it does not. A missing or unknown
    /// value is neither.
    /// </summary>
    [JsonPropertyName("activation_state")]
    public string ActivationState { get; init; } = string.Empty;

    /// <summary>The probes show a card that still waits for its activation.</summary>
    private const string UnactivatedState = "unactivated";

    /// <summary>The probes show a card that was activated.</summary>
    private const string ActivatedState = "activated";

    /// <summary>Whether the probes show a card that still waits for its activation.</summary>
    [JsonIgnore]
    public bool LooksUnactivated =>
        string.Equals(this.ActivationState, UnactivatedState, StringComparison.Ordinal);

    /// <summary>Whether the probes show a card that was activated.</summary>
    [JsonIgnore]
    public bool LooksActivated =>
        string.Equals(this.ActivationState, ActivatedState, StringComparison.Ordinal);

    /// <summary>Whether PIN 1 still waits for its activation.</summary>
    [JsonPropertyName("pin1_awaits_activation")]
    public bool Pin1AwaitsActivation { get; init; }

    /// <summary>Whether PIN 2 still waits for its activation.</summary>
    [JsonPropertyName("pin2_awaits_activation")]
    public bool Pin2AwaitsActivation { get; init; }

    /// <summary>
    /// Whether the card requires changing its initial Signature PIN 2 before
    /// document signing is allowed (EstEID 2025 DF 2F == 00).
    /// </summary>
    [JsonPropertyName("pin2_requires_change_before_signing")]
    public bool Pin2RequiresChangeBeforeSigning { get; init; }

    [JsonPropertyName("pin1")]
    public CredentialStatus? Pin1 { get; init; }

    [JsonPropertyName("pin2")]
    public CredentialStatus? Pin2 { get; init; }

    [JsonPropertyName("puk")]
    public CredentialStatus? Puk { get; init; }

    [JsonPropertyName("pin1_changed")]
    public bool? Pin1Changed { get; init; }

    [JsonPropertyName("pin2_changed")]
    public bool? Pin2Changed { get; init; }

    /// <summary>Effective pristine PIN retry limit for display.</summary>
    [JsonIgnore]
    public byte EffectiveRetryLimit =>
        this.RetryLimit > 0
            ? this.RetryLimit
            : (this.EstonianCard ? EstonianRetryLimit : FineidRetryLimit);

    /// <summary>Whether Basic PIN 1 is locked or on its last attempt (1-try floor).</summary>
    [JsonIgnore]
    public bool Pin1BelowFloor => IsPinBelowFloor(this.Pin1);

    /// <summary>Whether Signature PIN 2 is locked or on its last attempt (1-try floor).</summary>
    [JsonIgnore]
    public bool Pin2BelowFloor => IsPinBelowFloor(this.Pin2);

    /// <summary>Whether the PUK is on its last attempt (refused by the 1-try floor).</summary>
    [JsonIgnore]
    public bool PukOnLastTry =>
        this.Puk is { State: "ready", AttemptsRemaining: RetryFloorRefused };

    /// <summary>Whether the PUK is blocked (locked / 0 tries) or on its last attempt.</summary>
    [JsonIgnore]
    public bool PukUnavailable => IsPinBelowFloor(this.Puk);

    /// <summary>Whether any credential requires recovery attention.</summary>
    [JsonIgnore]
    public bool NeedsRecovery =>
        !this.LooksUnactivated
        && (this.PukUnavailable || this.Pin1BelowFloor || this.Pin2BelowFloor);

    /// <summary>Whether the PUK can currently be used to reset a PIN.</summary>
    [JsonIgnore]
    public bool PukCanReset => this.Puk is not null && !this.PukUnavailable;

    /// <summary>Whether PIN 1 can currently be changed with the current PIN 1.</summary>
    [JsonIgnore]
    public bool CanChangePin1 =>
        !this.LooksUnactivated && this.Pin1 is not null && !this.Pin1BelowFloor;

    /// <summary>Whether PIN 2 can currently be changed with the current PIN 2.</summary>
    [JsonIgnore]
    public bool CanChangePin2 =>
        !this.LooksUnactivated && this.Pin2 is not null && !this.Pin2BelowFloor;

    /// <summary>Whether this card can currently sign documents.</summary>
    [JsonIgnore]
    public bool CanSign =>
        !this.LooksUnactivated
        && this.Pin2 is not null
        && !this.Pin2BelowFloor
        && !this.Pin2RequiresChangeBeforeSigning
        && !string.IsNullOrEmpty(this.Serial);

    /// <summary>Whether the PIN Codes page should open automatically once for this card.</summary>
    [JsonIgnore]
    public bool OpensPinCodesAutomatically =>
        this.LooksUnactivated || this.NeedsRecovery || this.Pin2RequiresChangeBeforeSigning;

    /// <summary>Stable per-card identity key (`reader\u001fserial`), or null without a serial.</summary>
    [JsonIgnore]
    public string? IdentityKey =>
        string.IsNullOrEmpty(this.Serial) ? null : $"{this.Reader}\u001f{this.Serial}";

    private static bool IsPinBelowFloor(CredentialStatus? status) =>
        status is not null
        && (
            string.Equals(status.State, "locked", StringComparison.Ordinal)
            || (
                string.Equals(status.State, "ready", StringComparison.Ordinal)
                && status.AttemptsRemaining is byte retries
                && retries <= RetryFloorRefused
            )
        );
}

/// <summary>What a PACE-protected contactless session reports about the card.</summary>
internal sealed class ContactlessSnapshot
{
    [JsonPropertyName("reader")]
    public string Reader { get; init; } = string.Empty;

    [JsonPropertyName("serial")]
    public string Serial { get; init; } = string.Empty;

    [JsonPropertyName("person")]
    public string Person { get; init; } = string.Empty;

    [JsonPropertyName("pin1")]
    public CredentialStatus? Pin1 { get; init; }

    [JsonPropertyName("pin2")]
    public CredentialStatus? Pin2 { get; init; }

    [JsonPropertyName("puk")]
    public CredentialStatus? Puk { get; init; }
}

/// <summary>The outcome of a PIN change, PIN reset, or card activation.</summary>
internal sealed class MutationResult
{
    [JsonPropertyName("succeeded")]
    public bool Succeeded { get; init; }

    [JsonPropertyName("outcome")]
    public string Outcome { get; init; } = string.Empty;

    [JsonPropertyName("message")]
    public string Message { get; init; } = string.Empty;

    [JsonPropertyName("attempts_remaining")]
    public byte? AttemptsRemaining { get; init; }

    [JsonPropertyName("status_word")]
    public ushort? StatusWord { get; init; }
}

/// <summary>Reflection-free serialization metadata for the Local Card boundary.</summary>
[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = false)]
[JsonSerializable(typeof(NativeEnvelope<ReaderList>))]
[JsonSerializable(typeof(NativeEnvelope<LocalCardSnapshot>))]
[JsonSerializable(typeof(NativeEnvelope<LocalCardSupport>))]
[JsonSerializable(typeof(NativeEnvelope<ContactlessSnapshot>))]
[JsonSerializable(typeof(NativeEnvelope<MutationResult>))]
[JsonSerializable(typeof(NativeEnvelope<ContainerVerifyReport>))]
[JsonSerializable(typeof(NativeEnvelope<DocumentSignReport>))]
[JsonSerializable(typeof(string[]))]
internal sealed partial class LocalCardJsonContext : JsonSerializerContext;

/// Mirror of the settings-ffi JSON for the local-card lane probe.
internal sealed class LocalCardSupport
{
    [JsonPropertyName("state")]
    public string State { get; init; } = "unknown";

    [JsonPropertyName("reader_count")]
    public int? ReaderCount { get; init; }
}
