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

using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;

/// <summary>
/// The macOS-aligned PIN Codes page: 4-tab Change/Reset PIN selector with
/// 1-try-floor recovery guidance, EstEID 2025 initial PIN 2 notice, Attempts
/// left footer, and card activation.
/// Every modifying command is bound to the inspected reader and card serial;
/// secrets are cleared on submit, tab switch, card swap, and page exit.
/// </summary>
[SuppressMessage(
    "Performance",
    "CA1812:Avoid uninstantiated internal classes",
    Justification = "Instantiated by the root Frame through XAML type activation."
)]
internal sealed partial class CardPage : Page
{
    private static readonly TimeSpan ReaderPollInterval = TimeSpan.FromSeconds(2);
    private const int CommandDigitCapacity = 12;
    private const int DefaultPin1MinDigits = 4;
    private const int DefaultEstonianPin2MinDigits = 5;
    private const int DefaultFineidPin2MinDigits = 6;
    private const int DefaultPukMinDigits = 8;
    private const string ValidGlyph = "\uE73E";
    private const string InvalidGlyph = "\uE711";
    private const string DifferGlyph = "\uE7BA";

    private readonly DispatcherTimer readerPollTimer;
    private LocalCardSnapshot? snapshot;
    private bool busy;
    private bool isLoaded;
    private bool refreshingReaders;
    private bool polling;
    private bool modalDialogOpen;
    private string? lastInspectedReader;
    private string? declinedAccessNumberReader;
    private string? requestedReader;
    private LocalCardSnapshot? handedOver;
    private PinCodeTask? requestedTask;
    private PinCodeTask? activeTask;
    private bool activationShown;

    public CardPage()
    {
        this.InitializeComponent();
        this.readerPollTimer = new DispatcherTimer { Interval = ReaderPollInterval };
        this.readerPollTimer.Tick += (s, e) => this.PollReaders();
        this.Loaded += this.OnLoaded;
        this.Unloaded += this.OnUnloaded;
    }

    private async void OnLoaded(object sender, RoutedEventArgs args)
    {
        this.isLoaded = true;
        if (this.handedOver is LocalCardSnapshot inspected)
        {
            this.handedOver = null;
            this.ShowInspected(inspected);
        }

        await this.RefreshReadersAsync().ConfigureAwait(true);
        if (this.isLoaded && ReferenceEquals(this.Frame?.Content, this))
        {
            this.readerPollTimer.Start();
        }
    }

    private void OnUnloaded(object sender, RoutedEventArgs args)
    {
        this.isLoaded = false;
        this.declinedAccessNumberReader = null;
        this.readerPollTimer.Stop();
        this.ClearAllSecretFields();
    }

    protected override void OnNavigatedTo(NavigationEventArgs args)
    {
        base.OnNavigatedTo(args);
        if (args.Parameter is CardPageNavigation nav)
        {
            this.requestedReader = nav.Reader ?? nav.Snapshot?.Reader;
            this.handedOver = nav.Snapshot;
            this.requestedTask = nav.InitialTask;
        }
        else if (args.Parameter is LocalCardSnapshot inspected)
        {
            this.requestedReader = inspected.Reader;
            this.handedOver = inspected;
            this.requestedTask = null;
        }
        else
        {
            this.requestedReader = args.Parameter as string;
            this.handedOver = null;
            this.requestedTask = null;
        }
    }

    protected override void OnNavigatedFrom(NavigationEventArgs args)
    {
        base.OnNavigatedFrom(args);
        this.ClearAllSecretFields();
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void timer handler terminates the process; reader polling tolerates transient failures."
    )]
    private async void PollReaders()
    {
        if (this.busy || this.polling || this.modalDialogOpen)
        {
            return;
        }

        this.polling = true;
        try
        {
            IReadOnlyList<string> readers = await Task.Run(LocalCardService.PresentReaders)
                .ConfigureAwait(true);
            IReadOnlyList<string> shown =
                this.ReaderComboBox.ItemsSource as IReadOnlyList<string> ?? [];
            if (
                this.isLoaded
                && !this.busy
                && !this.modalDialogOpen
                && !readers.SequenceEqual(shown, StringComparer.Ordinal)
            )
            {
                await this.RefreshReadersAsync(fromPoll: true).ConfigureAwait(true);
            }
        }
        catch (Exception)
        {
            // Next tick retries; explicit actions surface errors in the status bar.
        }
        finally
        {
            this.polling = false;
        }
    }

    private async void ReaderComboBox_SelectionChanged(
        object sender,
        SelectionChangedEventArgs args
    )
    {
        if (this.refreshingReaders || this.busy || this.modalDialogOpen)
        {
            return;
        }

        if (this.SelectedReader() is null)
        {
            this.ClearCard();
            return;
        }

        this.declinedAccessNumberReader = null;
        await this.RunCardOperationAsync(this.InspectSelectedReaderAsync).ConfigureAwait(true);
    }

    private void TaskTab_Click(object sender, RoutedEventArgs args)
    {
        if (this.busy)
        {
            this.SyncTaskTabChecks();
            return;
        }

        PinCodeTask chosen = sender switch
        {
            _ when ReferenceEquals(sender, this.ChangePin1Tab) => PinCodeTask.ChangePin1,
            _ when ReferenceEquals(sender, this.ChangePin2Tab) => PinCodeTask.ChangePin2,
            _ when ReferenceEquals(sender, this.ResetPin1Tab) => PinCodeTask.ResetPin1,
            _ => PinCodeTask.ResetPin2,
        };

        if (this.activeTask == chosen)
        {
            this.SyncTaskTabChecks();
            return;
        }

        this.activeTask = chosen;
        Clear(this.FirstSecretBox, this.NewSecretBox, this.ConfirmSecretBox);
        this.ApplyActiveTaskPresentation();
        _ = this.FirstSecretBox.Focus(FocusState.Programmatic);
    }

    private void PinEntry_Changed(object sender, RoutedEventArgs args)
    {
        if (sender is PasswordBox box && StripNonDigitsIfNeeded(box))
        {
            return;
        }

        this.UpdatePinActionEnabled();
    }

    private async void PinActionButton_Click(object sender, RoutedEventArgs args)
    {
        string first = this.FirstSecretBox.Password;
        string next = this.NewSecretBox.Password;
        string confirmation = this.ConfirmSecretBox.Password;
        Clear(this.FirstSecretBox, this.NewSecretBox, this.ConfirmSecretBox);
        this.UpdatePinActionEnabled();

        if (
            this.activeTask is not PinCodeTask task
            || !this.TryGetBoundCard(out string reader, out string serial)
        )
        {
            return;
        }

        PinSlot slot = task is PinCodeTask.ChangePin2 or PinCodeTask.ResetPin2
            ? PinSlot.Pin2
            : PinSlot.Pin1;
        bool usesPuk = task is PinCodeTask.ResetPin1 or PinCodeTask.ResetPin2;

        await this.RunMutationAsync(() =>
                usesPuk
                    ? LocalCardService.UnblockPin(reader, serial, slot, first, next, confirmation)
                    : LocalCardService.ChangePin(reader, serial, slot, first, next, confirmation)
            )
            .ConfigureAwait(true);
    }

    private void ActivationEntry_Changed(object sender, RoutedEventArgs args)
    {
        if (sender is PasswordBox box && StripNonDigitsIfNeeded(box))
        {
            return;
        }

        this.UpdateActivationForm();
    }

    private static bool StripNonDigitsIfNeeded(PasswordBox box)
    {
        string current = box.Password;
        bool hasNonDigit = false;
        for (int i = 0; i < current.Length; i++)
        {
            if (!char.IsAsciiDigit(current[i]))
            {
                hasNonDigit = true;
                break;
            }
        }

        if (!hasNonDigit)
        {
            return false;
        }

        char[] digits = new char[current.Length];
        try
        {
            int count = 0;
            for (int i = 0; i < current.Length; i++)
            {
                if (char.IsAsciiDigit(current[i]))
                {
                    digits[count++] = current[i];
                }
            }

            box.Password = new string(digits, 0, count);
            return true;
        }
        finally
        {
            Array.Clear(digits);
        }
    }

    private void UpdateActivationForm()
    {
        bool askPin1 = this.snapshot?.Pin1AwaitsActivation ?? true;
        bool askPin2 = this.snapshot?.Pin2AwaitsActivation ?? true;
        this.ActivationPin1Group.Visibility = askPin1 ? Visibility.Visible : Visibility.Collapsed;
        this.ActivationPin2Group.Visibility = askPin2 ? Visibility.Visible : Visibility.Collapsed;

        string code = this.ActivationCodeBox.Password;
        string pin1 = this.ActivationPin1Box.Password;
        string pin1Again = this.ActivationPin1ConfirmationBox.Password;
        string pin2 = this.ActivationPin2Box.Password;
        string pin2Again = this.ActivationPin2ConfirmationBox.Password;

        bool codeValid = this.snapshot?.ActivationCodeLength is int length && code.Length == length;
        LengthRange pin1Lengths =
            this.snapshot?.Pin1Lengths
            ?? new LengthRange { Min = DefaultPin1MinDigits, Max = CommandDigitCapacity };
        LengthRange pin2Lengths =
            this.snapshot?.Pin2Lengths
            ?? new LengthRange
            {
                Min =
                    this.snapshot?.EstonianCard == true
                        ? DefaultEstonianPin2MinDigits
                        : DefaultFineidPin2MinDigits,
                Max = CommandDigitCapacity,
            };
        bool pin1Valid = pin1Lengths.Accepts(pin1.Length);
        bool pin1Repeated = pin1Valid && string.Equals(pin1Again, pin1, StringComparison.Ordinal);
        bool pin1Differs = pin1Valid && pin1Lengths.Accepts(pin1Again.Length) && !pin1Repeated;
        bool pin2Valid = pin2Lengths.Accepts(pin2.Length);
        bool pin2Repeated = pin2Valid && string.Equals(pin2Again, pin2, StringComparison.Ordinal);
        bool pin2Differs = pin2Valid && pin2Lengths.Accepts(pin2Again.Length) && !pin2Repeated;

        Mark(this.ActivationCodeBoxMark, codeValid, differs: false, isEmpty: code.Length == 0);
        Mark(this.ActivationPin1BoxMark, pin1Valid, differs: false, isEmpty: pin1.Length == 0);
        Mark(
            this.ActivationPin1ConfirmationBoxMark,
            pin1Repeated,
            pin1Differs,
            pin1Again.Length == 0
        );
        Mark(this.ActivationPin2BoxMark, pin2Valid, differs: false, isEmpty: pin2.Length == 0);
        Mark(
            this.ActivationPin2ConfirmationBoxMark,
            pin2Repeated,
            pin2Differs,
            pin2Again.Length == 0
        );
        this.ActivateButton.IsEnabled =
            codeValid && (!askPin1 || pin1Repeated) && (!askPin2 || pin2Repeated);
    }

    private static int MaximumDigits(LengthRange? lengths) => lengths?.Max ?? CommandDigitCapacity;

    private void ApplyPinLimits()
    {
        LengthRange? pin1 = this.snapshot?.Pin1Lengths;
        LengthRange? pin2 = this.snapshot?.Pin2Lengths;
        this.ActivationPin1Box.MaxLength = MaximumDigits(pin1);
        this.ActivationPin1ConfirmationBox.MaxLength = MaximumDigits(pin1);
        this.ActivationPin2Box.MaxLength = MaximumDigits(pin2);
        this.ActivationPin2ConfirmationBox.MaxLength = MaximumDigits(pin2);
        if (this.activeTask is PinCodeTask task)
        {
            this.ApplyTaskLimits(task);
        }
    }

    private void ApplyTaskLimits(PinCodeTask task)
    {
        LengthRange? firstLengths = FirstSecretLengths(this.snapshot, task);
        LengthRange? newLengths = NewSecretLengths(this.snapshot, task);
        this.FirstSecretBox.MaxLength = MaximumDigits(firstLengths);
        this.NewSecretBox.MaxLength = MaximumDigits(newLengths);
        this.ConfirmSecretBox.MaxLength = MaximumDigits(newLengths);
    }

    private static LengthRange? FirstSecretLengths(
        LocalCardSnapshot? inspected,
        PinCodeTask task
    ) =>
        task switch
        {
            PinCodeTask.ChangePin1 => inspected?.Pin1Lengths,
            PinCodeTask.ChangePin2 => inspected?.Pin2Lengths,
            PinCodeTask.ResetPin1 or PinCodeTask.ResetPin2 => inspected?.PukLengths,
            _ => null,
        };

    private static LengthRange? NewSecretLengths(LocalCardSnapshot? inspected, PinCodeTask task) =>
        task is PinCodeTask.ChangePin2 or PinCodeTask.ResetPin2
            ? inspected?.Pin2Lengths
            : inspected?.Pin1Lengths;

    private static void Mark(FontIcon mark, bool valid, bool differs, bool isEmpty)
    {
        mark.Visibility = isEmpty ? Visibility.Collapsed : Visibility.Visible;
        string brush;
        string description;
        if (valid)
        {
            mark.Glyph = ValidGlyph;
            brush = "SystemFillColorSuccessBrush";
            description = "EntryValid";
        }
        else if (differs)
        {
            mark.Glyph = DifferGlyph;
            brush = "SystemFillColorCautionBrush";
            description = "EntriesDiffer";
        }
        else
        {
            mark.Glyph = InvalidGlyph;
            brush = "SystemFillColorCriticalBrush";
            description = "EntryInvalid";
        }

        AutomationProperties.SetName(mark, Strings.Get(description));
        if (LookupBrush(brush) is Brush found)
        {
            mark.Foreground = found;
        }
    }

    private async void ActivateButton_Click(object sender, RoutedEventArgs args)
    {
        bool askPin1 = this.snapshot?.Pin1AwaitsActivation ?? true;
        bool askPin2 = this.snapshot?.Pin2AwaitsActivation ?? true;
        string activationCode = this.ActivationCodeBox.Password;
        string pin1 = askPin1 ? this.ActivationPin1Box.Password : string.Empty;
        string pin1Confirmation = askPin1
            ? this.ActivationPin1ConfirmationBox.Password
            : string.Empty;
        string pin2 = askPin2 ? this.ActivationPin2Box.Password : string.Empty;
        string pin2Confirmation = askPin2
            ? this.ActivationPin2ConfirmationBox.Password
            : string.Empty;
        Clear(
            this.ActivationCodeBox,
            this.ActivationPin1Box,
            this.ActivationPin1ConfirmationBox,
            this.ActivationPin2Box,
            this.ActivationPin2ConfirmationBox
        );

        if (!this.TryGetBoundCard(out string reader, out string serial))
        {
            return;
        }

        await this.RunMutationAsync(() =>
                LocalCardService.Activate(
                    reader,
                    serial,
                    activationCode,
                    pin1,
                    pin1Confirmation,
                    pin2,
                    pin2Confirmation,
                    allowReactivate: false
                )
            )
            .ConfigureAwait(true);
    }

    private async Task RefreshReadersAsync(bool fromPoll = false)
    {
        if (this.busy || this.modalDialogOpen)
        {
            return;
        }

        string? previous = this.SelectedReader() ?? this.requestedReader;
        this.requestedReader = null;
        await this.RunCardOperationAsync(
                async () =>
                {
                    IReadOnlyList<string> readers = await Task.Run(LocalCardService.PresentReaders)
                        .ConfigureAwait(true);
                    if (
                        this.declinedAccessNumberReader is string declined
                        && !readers.Contains(declined, StringComparer.Ordinal)
                    )
                    {
                        this.declinedAccessNumberReader = null;
                    }

                    this.refreshingReaders = true;
                    try
                    {
                        this.ReaderComboBox.Visibility =
                            readers.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
                        this.ReaderComboBox.ItemsSource = readers;
                        this.ReaderComboBox.SelectedItem =
                            previous is not null
                            && readers.Contains(previous, StringComparer.Ordinal)
                                ? previous
                            : readers.Count > 0 ? readers[0]
                            : null;
                    }
                    finally
                    {
                        this.refreshingReaders = false;
                    }

                    if (readers.Count == 0)
                    {
                        this.ClearCard();
                        this.StatusInfoBar.IsOpen = false;
                        if (this.Frame?.CanGoBack == true)
                        {
                            this.Frame.GoBack();
                        }

                        return;
                    }

                    await this.InspectSelectedReaderAsync().ConfigureAwait(true);
                },
                skipDeclinedAccessNumberPrompt: fromPoll
            )
            .ConfigureAwait(true);
    }

    private async Task InspectSelectedReaderAsync()
    {
        string? reader = this.SelectedReader();
        this.lastInspectedReader = reader;
        if (reader is null)
        {
            this.ClearCard();
            return;
        }

        LocalCardSnapshot inspected = await Task.Run(() => LocalCardService.Inspect(reader))
            .ConfigureAwait(true);
        if (!string.Equals(this.snapshot?.Serial, inspected.Serial, StringComparison.Ordinal))
        {
            this.ClearAllSecretFields();
            this.activeTask = null;
            this.activationShown = false;
        }

        this.ShowInspected(inspected);
        this.StatusInfoBar.IsOpen = false;
    }

    private void ShowInspected(LocalCardSnapshot inspected)
    {
        this.snapshot = inspected;
        if (inspected.ActivationCodeLength is int codeLength)
        {
            this.ActivationCodeBox.MaxLength = codeLength;
        }

        this.ApplyPinLimits();
        this.UpdateActivationForm();
        this.ManagementPanel.IsHitTestVisible = true;
        this.ManagementPanel.Opacity = 1;
        this.ShowCardSections(inspected);
    }

    private void ShowCardSections(LocalCardSnapshot? inspected)
    {
        if (inspected is null)
        {
            this.PinCodesPanel.Visibility = Visibility.Collapsed;
            this.ActivationBorder.Visibility = Visibility.Collapsed;
            this.activationShown = false;
            this.activeTask = null;
            return;
        }

        bool unactivated = inspected.LooksUnactivated;
        bool activated = inspected.LooksActivated;
        string title = Strings.Get(
            inspected.OrganizationCard
                ? "OrganisationCardActivationHeading"
                : "IdentityCardActivationHeading"
        );
        this.ActivationHeading.Text = title;
        AutomationProperties.SetName(this.ActivationPanel, title);

        Visibility managing = unactivated ? Visibility.Collapsed : Visibility.Visible;
        this.PinCodesPanel.Visibility = managing;
        this.ActivationBorder.Visibility = activated ? Visibility.Collapsed : Visibility.Visible;

        if (!unactivated)
        {
            this.ConfigurePinCodesPanel(inspected);
        }

        if (unactivated && !this.activationShown)
        {
            _ = this.ActivationCodeBox.Focus(FocusState.Programmatic);
        }

        this.activationShown = unactivated;
    }

    private void ConfigurePinCodesPanel(LocalCardSnapshot inspected)
    {
        // Critical 1-try-floor recovery banner
        if (inspected.NeedsRecovery)
        {
            (string line1, string line2) =
                inspected.PukUnavailable
                    ? (Strings.Get("RecoveryPukLine1"), Strings.Get("RecoveryPukLine2"))
                : inspected.Pin1BelowFloor
                    ? (Strings.Get("RecoveryPin1Line1"), Strings.Get("RecoveryPin1Line2"))
                : (Strings.Get("RecoveryPin2Line1"), Strings.Get("RecoveryPin2Line2"));
            this.RecoveryLine1Text.Text = line1;
            this.RecoveryLine2Text.Text = line2;
            this.RecoveryPanel.Visibility = Visibility.Visible;
        }
        else
        {
            this.RecoveryPanel.Visibility = Visibility.Collapsed;
        }

        // EstEID 2025 initial PIN 2 notice (shown even if PIN 2 status is unreadable)
        this.CardPagePin2Notice.Visibility =
            inspected.Pin2RequiresChangeBeforeSigning && !inspected.Pin2BelowFloor
                ? Visibility.Visible
                : Visibility.Collapsed;

        // Allowed tasks for current retry health
        List<PinCodeTask> allowed = AllowedTasksFor(inspected);
        bool showPin1Change = allowed.Contains(PinCodeTask.ChangePin1);
        bool showPin2Change = allowed.Contains(PinCodeTask.ChangePin2);
        bool showPin1Reset = allowed.Contains(PinCodeTask.ResetPin1);
        bool showPin2Reset = allowed.Contains(PinCodeTask.ResetPin2);

        SetTabVisibility(this.ChangePin1Tab, this.ChangePin1Col, showPin1Change);
        SetTabVisibility(this.ChangePin2Tab, this.ChangePin2Col, showPin2Change);
        SetTabVisibility(this.ResetPin1Tab, this.ResetPin1Col, showPin1Reset);
        SetTabVisibility(this.ResetPin2Tab, this.ResetPin2Col, showPin2Reset);

        if (allowed.Count == 0)
        {
            this.activeTask = null;
            Clear(this.FirstSecretBox, this.NewSecretBox, this.ConfirmSecretBox);
            this.TaskTabsContainer.Visibility = Visibility.Collapsed;
            this.PinFormPanel.Visibility = Visibility.Collapsed;
        }
        else
        {
            PinCodeTask? requested = this.requestedTask;
            this.requestedTask = null;
            bool focusFirstField = false;
            if (requested is PinCodeTask chosen && allowed.Contains(chosen))
            {
                this.activeTask = chosen;
                focusFirstField = true;
            }
            else if (this.activeTask is not PinCodeTask current || !allowed.Contains(current))
            {
                this.activeTask = DefaultTaskFor(inspected, allowed);
                Clear(this.FirstSecretBox, this.NewSecretBox, this.ConfirmSecretBox);
            }

            this.TaskTabsContainer.Visibility = Visibility.Visible;
            this.PinFormPanel.Visibility = Visibility.Visible;
            this.ApplyActiveTaskPresentation();
            if (focusFirstField && this.isLoaded)
            {
                _ = this.FirstSecretBox.Focus(FocusState.Programmatic);
            }
        }

        this.UpdateAttemptsFooter(inspected);
    }

    private static List<PinCodeTask> AllowedTasksFor(LocalCardSnapshot inspected)
    {
        List<PinCodeTask> allowed = [];
        if (inspected.CanChangePin1)
        {
            allowed.Add(PinCodeTask.ChangePin1);
        }

        if (inspected.CanChangePin2)
        {
            allowed.Add(PinCodeTask.ChangePin2);
        }

        if (inspected.PukCanReset)
        {
            if (inspected.Pin1 is not null)
            {
                allowed.Add(PinCodeTask.ResetPin1);
            }

            if (inspected.Pin2 is not null)
            {
                allowed.Add(PinCodeTask.ResetPin2);
            }
        }

        return allowed;
    }

    private static PinCodeTask DefaultTaskFor(
        LocalCardSnapshot inspected,
        List<PinCodeTask> allowed
    )
    {
        if (inspected.Pin1BelowFloor && allowed.Contains(PinCodeTask.ResetPin1))
        {
            return PinCodeTask.ResetPin1;
        }

        if (inspected.Pin2BelowFloor && allowed.Contains(PinCodeTask.ResetPin2))
        {
            return PinCodeTask.ResetPin2;
        }

        if (inspected.Pin2RequiresChangeBeforeSigning && allowed.Contains(PinCodeTask.ChangePin2))
        {
            return PinCodeTask.ChangePin2;
        }

        return allowed[0];
    }

    private static void SetTabVisibility(ToggleButton tab, ColumnDefinition column, bool visible)
    {
        tab.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        column.Width = visible ? new GridLength(1, GridUnitType.Star) : new GridLength(0);
    }

    private void SyncTaskTabChecks()
    {
        this.ChangePin1Tab.IsChecked = this.activeTask == PinCodeTask.ChangePin1;
        this.ChangePin2Tab.IsChecked = this.activeTask == PinCodeTask.ChangePin2;
        this.ResetPin1Tab.IsChecked = this.activeTask == PinCodeTask.ResetPin1;
        this.ResetPin2Tab.IsChecked = this.activeTask == PinCodeTask.ResetPin2;
    }

    private void ApplyActiveTaskPresentation()
    {
        this.SyncTaskTabChecks();
        if (this.activeTask is not PinCodeTask task)
        {
            this.PinActionButton.IsEnabled = false;
            return;
        }

        (string firstKey, string newKey, string confirmKey, string actionKey) = task switch
        {
            PinCodeTask.ChangePin1 => (
                "CurrentPin1Field",
                "NewPin1Field",
                "RepeatPin1Field",
                "ChangePin1Action"
            ),
            PinCodeTask.ChangePin2 => (
                "CurrentPin2Field",
                "NewPin2Field",
                "RepeatPin2Field",
                "ChangePin2Action"
            ),
            PinCodeTask.ResetPin1 => (
                "PukField",
                "NewPin1Field",
                "RepeatPin1Field",
                "ResetPin1Action"
            ),
            _ => ("PukField", "NewPin2Field", "RepeatPin2Field", "ResetPin2Action"),
        };

        string firstLabel = Strings.Get(firstKey);
        string newLabel = Strings.Get(newKey);
        string confirmLabel = Strings.Get(confirmKey);
        string actionLabel = Strings.Get(actionKey);

        this.FirstSecretBox.Header = firstLabel;
        AutomationProperties.SetName(this.FirstSecretBox, firstLabel);
        this.NewSecretBox.Header = newLabel;
        AutomationProperties.SetName(this.NewSecretBox, newLabel);
        this.ConfirmSecretBox.Header = confirmLabel;
        AutomationProperties.SetName(this.ConfirmSecretBox, confirmLabel);
        this.PinActionButton.Content = actionLabel;
        AutomationProperties.SetName(this.PinActionButton, actionLabel);

        this.ApplyTaskLimits(task);
        this.UpdatePinActionEnabled();
    }

    private void UpdatePinActionEnabled()
    {
        if (
            this.snapshot is not LocalCardSnapshot inspected
            || this.activeTask is not PinCodeTask task
        )
        {
            this.PinActionButton.IsEnabled = false;
            return;
        }

        string first = this.FirstSecretBox.Password;
        string next = this.NewSecretBox.Password;
        string confirm = this.ConfirmSecretBox.Password;
        bool usesPuk = task is PinCodeTask.ResetPin1 or PinCodeTask.ResetPin2;
        LengthRange firstRange =
            FirstSecretLengths(inspected, task) ?? FallbackFirstRange(inspected, task);
        LengthRange newRange =
            NewSecretLengths(inspected, task) ?? FallbackNewRange(inspected, task);
        bool firstOk = firstRange.Accepts(first.Length);
        bool nextOk = newRange.Accepts(next.Length);
        bool matches = string.Equals(next, confirm, StringComparison.Ordinal);
        bool differs = usesPuk || !string.Equals(first, next, StringComparison.Ordinal);
        this.PinActionButton.IsEnabled = !this.busy && firstOk && nextOk && matches && differs;
    }

    private static LengthRange FallbackFirstRange(LocalCardSnapshot inspected, PinCodeTask task) =>
        task switch
        {
            PinCodeTask.ChangePin1 => new LengthRange
            {
                Min = DefaultPin1MinDigits,
                Max = CommandDigitCapacity,
            },
            PinCodeTask.ChangePin2 => new LengthRange
            {
                Min = inspected.EstonianCard
                    ? DefaultEstonianPin2MinDigits
                    : DefaultFineidPin2MinDigits,
                Max = CommandDigitCapacity,
            },
            _ => new LengthRange { Min = DefaultPukMinDigits, Max = CommandDigitCapacity },
        };

    private static LengthRange FallbackNewRange(LocalCardSnapshot inspected, PinCodeTask task) =>
        task is PinCodeTask.ChangePin2 or PinCodeTask.ResetPin2
            ? new LengthRange
            {
                Min = inspected.EstonianCard
                    ? DefaultEstonianPin2MinDigits
                    : DefaultFineidPin2MinDigits,
                Max = CommandDigitCapacity,
            }
            : new LengthRange { Min = DefaultPin1MinDigits, Max = CommandDigitCapacity };

    private void UpdateAttemptsFooter(LocalCardSnapshot inspected)
    {
        this.AttemptsEntriesPanel.Children.Clear();
        byte limit = inspected.EffectiveRetryLimit;

        List<(string Text, bool Critical)> entries = [];
        AddAttemptEntry(
            entries,
            Strings.Get("Pin1Label"),
            inspected.Pin1,
            limit,
            inspected.Pin1BelowFloor,
            showDenominator: true
        );
        AddAttemptEntry(
            entries,
            Strings.Get("Pin2Label"),
            inspected.Pin2,
            limit,
            inspected.Pin2BelowFloor,
            showDenominator: true
        );
        AddAttemptEntry(
            entries,
            Strings.Get("PukField"),
            inspected.Puk,
            limit,
            inspected.PukUnavailable,
            showDenominator: false
        );

        if (entries.Count == 0)
        {
            this.AttemptsPanel.Visibility = Visibility.Collapsed;
            return;
        }

        Brush? criticalBrush = LookupBrush("SystemFillColorCriticalBrush");
        Brush? secondaryBrush = LookupBrush("TextFillColorSecondaryBrush");
        Style? captionStyle =
            Application.Current.Resources.TryGetValue("CaptionTextBlockStyle", out object? style)
            && style is Style foundStyle
                ? foundStyle
                : null;

        foreach ((string text, bool critical) in entries)
        {
            TextBlock entryBlock = new()
            {
                Text = text,
                Foreground = critical ? criticalBrush : secondaryBrush,
            };
            if (captionStyle is not null)
            {
                entryBlock.Style = captionStyle;
            }

            this.AttemptsEntriesPanel.Children.Add(entryBlock);
        }

        this.AttemptsPanel.Visibility = Visibility.Visible;
    }

    private static void AddAttemptEntry(
        List<(string Text, bool Critical)> entries,
        string name,
        CredentialStatus? status,
        byte limit,
        bool critical,
        bool showDenominator
    )
    {
        if (status is null)
        {
            return;
        }

        string? value;
        if (string.Equals(status.State, "verified", StringComparison.Ordinal))
        {
            return;
        }

        if (string.Equals(status.State, "ready", StringComparison.Ordinal))
        {
            if (status.AttemptsRemaining is not byte retries || retries >= limit)
            {
                return;
            }

            value =
                retries == 0 ? Strings.Get("AttemptsBlocked")
                : showDenominator ? string.Create(CultureInfo.CurrentCulture, $"{retries}/{limit}")
                : string.Create(CultureInfo.CurrentCulture, $"{retries}");
        }
        else if (string.Equals(status.State, "locked", StringComparison.Ordinal))
        {
            value = Strings.Get("AttemptsBlocked");
        }
        else
        {
            value = Strings.Get("AttemptsUnknown");
        }

        entries.Add(($"{name} {value}", critical));
    }

    private async Task RunMutationAsync(Func<MutationResult> operation)
    {
        await this.RunCardOperationAsync(async () =>
            {
                MutationResult result = await Task.Run(operation).ConfigureAwait(true);
                await this.InspectSelectedReaderAsync().ConfigureAwait(true);
                if (result.Succeeded)
                {
                    this.ShowSuccess(result.Message);
                }
                else
                {
                    this.ShowStatus(InfoBarSeverity.Warning, result.Message);
                }
            })
            .ConfigureAwait(true);
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "Card operations are invoked from async void UI event handlers; catching unexpected failures here prevents process termination and surfaces a safe localized error."
    )]
    private async Task RunCardOperationAsync(
        Func<Task> operation,
        bool allowAccessNumberPrompt = true,
        bool skipDeclinedAccessNumberPrompt = false
    )
    {
        if (this.busy)
        {
            return;
        }

        string? promptReader = null;
        this.lastInspectedReader = null;
        this.SetBusy(true);
        try
        {
            await operation().ConfigureAwait(true);
        }
        catch (NativeRappException error) when (error.Code == "access_number_required")
        {
            string? failedReader = this.lastInspectedReader;
            this.StatusInfoBar.IsOpen = false;
            this.ClearCard();
            bool stillSelected =
                failedReader is not null
                && string.Equals(this.SelectedReader(), failedReader, StringComparison.Ordinal);
            bool previouslyDeclined =
                skipDeclinedAccessNumberPrompt
                && failedReader is not null
                && string.Equals(
                    failedReader,
                    this.declinedAccessNumberReader,
                    StringComparison.Ordinal
                );
            if (allowAccessNumberPrompt && stillSelected && !previouslyDeclined)
            {
                promptReader = failedReader;
            }
            else if (previouslyDeclined)
            {
                this.ShowStatus(
                    InfoBarSeverity.Informational,
                    Strings.Get("ContactlessAccessNumber")
                );
            }
            else
            {
                this.ShowError(error.Message);
            }
        }
        catch (NativeRappException error)
        {
            this.ShowError(error.Message);
        }
        catch (JsonException)
        {
            this.ShowError(Strings.Get("CardServiceResponseUnreadable"));
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            this.ShowError(Strings.Get("CardServiceNotInstalled"));
        }
        catch (Exception error)
        {
#if DEBUG
            DevErrorLog.Report("card operation failed", error.GetType().Name);
#else
            _ = error;
#endif
            this.ShowError(Strings.Get("UnexpectedOperationError"));
        }
        finally
        {
            this.SetBusy(false);
        }

        if (promptReader is string reader)
        {
            await this.PromptAccessNumberAsync(reader).ConfigureAwait(true);
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "Access-number prompting can run from async void handlers; catching dialog failures prevents process termination and surfaces a safe localized error."
    )]
    private async Task PromptAccessNumberAsync(string reader)
    {
        if (!this.isLoaded || !ReferenceEquals(this.Frame?.Content, this))
        {
            return;
        }

        if (this.modalDialogOpen || this.XamlRoot is null)
        {
            this.ShowStatus(InfoBarSeverity.Informational, Strings.Get("ContactlessAccessNumber"));
            return;
        }

        bool primed;
        this.modalDialogOpen = true;
        try
        {
            var dialog = new AccessNumberDialog(reader) { XamlRoot = this.XamlRoot };
            _ = await dialog.ShowAsync();
            primed = dialog.Primed;
        }
        catch (Exception error)
        {
#if DEBUG
            DevErrorLog.Report("access number dialog failed", error.GetType().Name);
#else
            _ = error;
#endif
            this.ShowError(Strings.Get("UnexpectedOperationError"));
            return;
        }
        finally
        {
            this.modalDialogOpen = false;
        }

        if (!this.isLoaded || !ReferenceEquals(this.Frame?.Content, this))
        {
            return;
        }

        string? currentReader = this.SelectedReader();
        if (currentReader is null)
        {
            this.ClearCard();
            if (this.Frame?.CanGoBack == true)
            {
                this.Frame.GoBack();
            }

            return;
        }

        if (!string.Equals(currentReader, reader, StringComparison.Ordinal))
        {
            await this.RunCardOperationAsync(this.InspectSelectedReaderAsync).ConfigureAwait(true);
            return;
        }

        if (primed)
        {
            this.declinedAccessNumberReader = null;
            await this.RunCardOperationAsync(
                    this.InspectSelectedReaderAsync,
                    allowAccessNumberPrompt: false
                )
                .ConfigureAwait(true);
        }
        else
        {
            this.declinedAccessNumberReader = reader;
            if (
                this.ReaderComboBox.Visibility != Visibility.Visible
                && this.Frame?.CanGoBack == true
            )
            {
                this.Frame.GoBack();
            }
            else
            {
                this.ShowStatus(
                    InfoBarSeverity.Informational,
                    Strings.Get("ContactlessAccessNumber")
                );
            }
        }
    }

    private bool TryGetBoundCard(out string reader, out string serial)
    {
        reader = this.SelectedReader() ?? string.Empty;
        serial = this.snapshot?.Serial ?? string.Empty;
        if (reader.Length > 0 && serial.Length > 0)
        {
            return true;
        }

        this.ShowError(Strings.Get("InsertCardInContactReaderFirst"));
        return false;
    }

    private string? SelectedReader() => this.ReaderComboBox.SelectedItem as string;

    private static Brush? LookupBrush(string key) =>
        Application.Current.Resources.TryGetValue(key, out object? resource)
        && resource is Brush brush
            ? brush
            : null;

    private void ClearAllSecretFields() =>
        Clear(
            this.FirstSecretBox,
            this.NewSecretBox,
            this.ConfirmSecretBox,
            this.ActivationCodeBox,
            this.ActivationPin1Box,
            this.ActivationPin1ConfirmationBox,
            this.ActivationPin2Box,
            this.ActivationPin2ConfirmationBox
        );

    private static void Clear(params PasswordBox[] boxes)
    {
        foreach (PasswordBox box in boxes)
        {
            box.Password = string.Empty;
        }
    }

    private void ClearCard()
    {
        this.snapshot = null;
        this.ClearAllSecretFields();
        this.ManagementPanel.IsHitTestVisible = false;
        this.ManagementPanel.Opacity = 0.6;
        this.ShowCardSections(null);
    }

    private void SetBusy(bool busy)
    {
        this.busy = busy;
        this.ActionRoot.IsHitTestVisible = !busy;
        this.BusyOverlay.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        this.BusyOverlay.IsHitTestVisible = busy;
        this.UpdatePinActionEnabled();
    }

    private void ShowSuccess(string message) => this.ShowStatus(InfoBarSeverity.Success, message);

    private void ShowError(string message) => this.ShowStatus(InfoBarSeverity.Error, message);

    private void ShowStatus(InfoBarSeverity severity, string message)
    {
        this.StatusInfoBar.Severity = severity;
        this.StatusInfoBar.Message = message;
        this.StatusInfoBar.IsOpen = true;
    }
}
