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
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.UI;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.UI;
using WinRT.Interop;

/// <summary>
/// The macOS-aligned single-window main screen: rounded status/identity row
/// with the PIN Codes / Remote Access button box, EstEID 2025 initial PIN 2
/// notice, multi-file drag-and-drop pile with PDF/ASiC-E selection, centered
/// Verify… and Sign… actions, and a modal Signature PIN 2 prompt bound to the
/// displayed card and document batch.
/// </summary>
[SuppressMessage(
    "Performance",
    "CA1812:Avoid uninstantiated internal classes",
    Justification = "Instantiated by the root Frame through XAML type activation."
)]
internal sealed partial class MainPage : Page
{
    private const int DefaultEstonianPin2MinLength = 5;
    private const int DefaultFineidPin2MinLength = 6;
    private const int DefaultPin2MaxLength = 12;
    private const int OutcomeAutoClearSeconds = 3;

    /// <summary>Pairing-state poll cadence.</summary>
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(700);

    /// <summary>How long a card that could not be read is left alone.</summary>
    private static readonly TimeSpan RetryInterval = TimeSpan.FromSeconds(30);

    private static readonly SolidColorBrush OrangeNoticeBrush = new(
        Color.FromArgb(0xFF, 0xD9, 0x77, 0x06)
    );

    private readonly DispatcherQueue dispatcher;
    private readonly DispatcherTimer cardPollTimer;
    private readonly List<string> queuedDocuments = [];

    private LocalCardSnapshot? localCard;
    private string? remoteHolder;
    private string? contactlessReaderWithoutCan;
    private bool hasPairing;
    private string? selectedReader;
    private bool started;
    private bool updatingReaders;
    private bool updatingFormat;
    private bool documentBusy;
    private bool pairing;
    private bool checkingLocalCard;
    private IReadOnlyList<string>? inspectedReaders;
    private DateTimeOffset? retryAt;
    private string? autoOpenedCardKey;
    private DocumentFormat selectedFormat = DocumentFormat.Pades;
    private ulong batchRevision;
    private string? pendingFailure;
    private string? pendingOutcome;
    private CancellationTokenSource? outcomeClearCts;

    public MainPage()
    {
        this.InitializeComponent();
        this.dispatcher = DispatcherQueue.GetForCurrentThread();
        this.cardPollTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        this.cardPollTimer.Tick += (s, e) => this.CheckLocalCard();
        this.DiagnosticsText.Text = DiagnosticsLabel();
#if DEBUG
        this.DiagnosticsText.Tapped += (sender, args) => DevErrorWindow.ShowWindow();
#endif
        this.Loaded += this.OnLoaded;
        this.Unloaded += this.OnUnloaded;
        this.RefreshUi();
    }

#if DEBUG
    private const string AutoPairArgument = "--pair";
#endif

    private async void OnLoaded(object sender, RoutedEventArgs args)
    {
        this.inspectedReaders = null;
        if (this.started)
        {
            this.cardPollTimer.Start();
            await this.CheckLocalCardAsync().ConfigureAwait(true);
            return;
        }

        this.started = true;
        await this.CheckLocalCardAsync().ConfigureAwait(true);
        if (ReferenceEquals(this.Frame.Content, this))
        {
            this.ContentRoot.Visibility = Visibility.Visible;
        }

        this.cardPollTimer.Start();
        _ = Task.Run(FirewallService.DisableLegacyRule);
        this.ShowDriverLaneHintIfNeeded();
        bool quiet = true;
#if DEBUG
        quiet = !Array.Exists(
            Environment.GetCommandLineArgs(),
            argument => argument == AutoPairArgument
        );
#endif
        await this.RunRemoteCardAsync(quiet).ConfigureAwait(true);
    }

    private void OnUnloaded(object sender, RoutedEventArgs args)
    {
        this.cardPollTimer.Stop();
        this.CancelOutcomeAutoClear();
    }

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs args)
    {
        base.OnNavigatedTo(args);
        if (this.started)
        {
            this.ContentRoot.Visibility = Visibility.Visible;
        }
    }

    private void Pins_Click(object sender, RoutedEventArgs args) =>
        this.OpenCardPage(this.localCard, initialTask: null);

    private async void RemoteAccess_Click(object sender, RoutedEventArgs args) =>
        await this.PairAndReadAsync().ConfigureAwait(true);

    private void OpenCardPage(
        LocalCardSnapshot? snapshot,
        PinCodeTask? initialTask,
        string? readerOverride = null
    )
    {
        CardPageNavigation payload = new()
        {
            Reader = readerOverride ?? snapshot?.Reader ?? this.selectedReader,
            Snapshot = snapshot,
            InitialTask = initialTask,
        };
        _ = this.Frame.Navigate(typeof(CardPage), payload);
    }

    private static string DiagnosticsLabel()
    {
        Version? version = System.Reflection.Assembly.GetExecutingAssembly().GetName().Version;
        return version is null
            ? "RefineID"
            : $"RefineID {version.Major}.{version.Minor}.{version.Build}.{version.Revision}";
    }

    private async void IdentityAction_Click(object sender, RoutedEventArgs args)
    {
        if (this.contactlessReaderWithoutCan is string reader)
        {
            this.OpenCardPage(snapshot: null, initialTask: null, readerOverride: reader);
            return;
        }

        await this.PairAndReadAsync().ConfigureAwait(true);
    }

    private async void ReaderSelectorBox_SelectionChanged(
        object sender,
        SelectionChangedEventArgs args
    )
    {
        if (this.updatingReaders || this.documentBusy)
        {
            return;
        }

        if (this.ReaderSelectorBox.SelectedItem is string reader)
        {
            this.selectedReader = reader;
            this.inspectedReaders = null;
            await this.CheckLocalCardAsync().ConfigureAwait(true);
        }
    }

    private async Task RunRemoteCardAsync(bool quiet)
    {
        ulong handle;
        try
        {
            handle = (await Task.Run(NativeRappService.OpenPairing).ConfigureAwait(true)).Handle;
        }
        catch (NativeRappException error) when (error.Code == "no_pairing")
        {
            if (!quiet)
            {
                await this.PairAndReadAsync().ConfigureAwait(true);
            }

            return;
        }
        catch (NativeRappException error)
        {
            if (!quiet)
            {
                this.ShowStatusError(error.Message);
            }

            return;
        }

        this.hasPairing = true;
        this.RefreshUi();
        await this.ReadPairedCardAsync(handle, quiet).ConfigureAwait(true);
    }

    private async Task PairAndReadAsync()
    {
        if (this.pairing)
        {
            return;
        }

        var dialog = new PairingDialog(this.dispatcher, PollInterval) { XamlRoot = this.XamlRoot };
        this.pairing = true;
        try
        {
            _ = await dialog.ShowAsync();
        }
        finally
        {
            this.pairing = false;
        }

        if (dialog.PairedHandle is ulong pairedHandle)
        {
            this.hasPairing = true;
            this.RefreshUi();
            await this.ReadPairedCardAsync(pairedHandle, quiet: false).ConfigureAwait(true);
        }
    }

    private async Task ReadPairedCardAsync(ulong handle, bool quiet)
    {
        if (!quiet)
        {
            this.SetBusy(true);
        }

        try
        {
            CardReading reading = await Task.Run(() => NativeRappService.ReadCard(handle))
                .ConfigureAwait(true);

            this.remoteHolder = reading.Identity.DisplayName;
            this.StatusInfoBar.IsOpen = false;
            this.RefreshUi();
        }
        catch (NativeRappException error) when (error.Code == "no_pairing")
        {
            // Absent phone is not shown as an error.
        }
        catch (NativeRappException error)
        {
            if (!quiet)
            {
                this.ShowStatusError(error.Message);
            }
        }
        finally
        {
            this.SetBusy(false);
            NativeRappService.EndPairing(handle);
        }
    }

    private async void ForgetIdentity_Click(object sender, RoutedEventArgs args)
    {
        this.ForgetIdentityButton.IsEnabled = false;
        try
        {
            await this.ForgetIdentityAsync().ConfigureAwait(true);
        }
        finally
        {
            this.ForgetIdentityButton.IsEnabled = true;
        }
    }

    private async Task ForgetIdentityAsync()
    {
        this.SetBusy(true);
        try
        {
            await Task.Run(NativeRappService.ForgetPairings).ConfigureAwait(true);
            this.StatusInfoBar.IsOpen = false;
            this.remoteHolder = null;
            this.hasPairing = false;
            this.RefreshUi();
        }
        catch (NativeRappException error)
        {
            this.ShowStatusError(error.Message);
            return;
        }
        finally
        {
            this.SetBusy(false);
        }

        await this.CheckLocalCardAsync().ConfigureAwait(true);
    }

    private async void ShowDriverLaneHintIfNeeded()
    {
        LocalCardSupport support = await Task.Run(LocalCardService.DetectLocalCardSupport)
            .ConfigureAwait(true);

        if (support.State == "driver_not_installed")
        {
            this.ShowInfoBar(InfoBarSeverity.Informational, Strings.Get("DriverLaneHint"));
        }
    }

    private async void CheckLocalCard() => await this.CheckLocalCardAsync().ConfigureAwait(true);

    private async Task CheckLocalCardAsync()
    {
        if (this.checkingLocalCard || this.documentBusy)
        {
            return;
        }

        this.checkingLocalCard = true;
        try
        {
            await this.InspectLocalCardOnChangeAsync().ConfigureAwait(true);
        }
        finally
        {
            this.checkingLocalCard = false;
        }
    }

    private async Task InspectLocalCardOnChangeAsync()
    {
        IReadOnlyList<string> readers;
        try
        {
            readers = await Task.Run(LocalCardService.PresentReaders).ConfigureAwait(true);
        }
        catch (NativeRappException)
        {
            this.inspectedReaders = null;
            this.autoOpenedCardKey = null;
            this.localCard = null;
            this.contactlessReaderWithoutCan = null;
            this.UpdateReaderSelector([]);
            this.RefreshUi();
            return;
        }

        if (
            this.inspectedReaders is not null
            && readers.SequenceEqual(this.inspectedReaders, StringComparer.Ordinal)
            && (this.retryAt is null || DateTimeOffset.UtcNow < this.retryAt)
        )
        {
            return;
        }

        this.retryAt = null;
        if (readers.Count == 0)
        {
            this.autoOpenedCardKey = null;
        }

        this.inspectedReaders = null;
        string? targetReader = null;
        string? promptReader = null;
        try
        {
            if (this.selectedReader is not null)
            {
                targetReader = readers.FirstOrDefault(r =>
                    string.Equals(r, this.selectedReader, StringComparison.Ordinal)
                );
                if (targetReader is null)
                {
                    this.selectedReader = null;
                }
            }

            if (targetReader is null && readers.Count > 0)
            {
                targetReader =
                    readers.FirstOrDefault(reader =>
                        !reader.Contains("Virtual", StringComparison.OrdinalIgnoreCase)
                    ) ?? readers[0];
            }

            this.UpdateReaderSelector(readers, targetReader);

            if (targetReader is not null)
            {
                LocalCardSnapshot snapshot = await Task.Run(() =>
                        LocalCardService.Inspect(targetReader)
                    )
                    .ConfigureAwait(true);
                this.selectedReader = targetReader;
                this.contactlessReaderWithoutCan = null;
                this.localCard = snapshot;
                this.inspectedReaders = readers;
                this.RefreshUi();
                this.AutoOpenPinCodesIfNeeded(snapshot);
                return;
            }

            this.localCard = null;
            this.contactlessReaderWithoutCan = null;
            this.inspectedReaders = readers;
            this.RefreshUi();
        }
        catch (NativeRappException error)
            when (error.Code == "access_number_required" && targetReader is not null)
        {
            this.autoOpenedCardKey = null;
            this.localCard = null;
            this.contactlessReaderWithoutCan = targetReader;
            this.inspectedReaders = readers;
            this.RefreshUi();
            promptReader = targetReader;
        }
        catch (NativeRappException)
        {
            this.autoOpenedCardKey = null;
            this.localCard = null;
            this.contactlessReaderWithoutCan = null;
            this.inspectedReaders = readers;
            this.retryAt = DateTimeOffset.UtcNow + RetryInterval;
            this.RefreshUi();
        }
        catch (JsonException)
        {
            this.autoOpenedCardKey = null;
            this.localCard = null;
            this.contactlessReaderWithoutCan = null;
            this.inspectedReaders = readers;
            this.retryAt = DateTimeOffset.UtcNow + RetryInterval;
            this.RefreshUi();
        }

        if (promptReader is string reader)
        {
            await this.PromptAccessNumberAsync(reader).ConfigureAwait(true);
        }
    }

    private void UpdateReaderSelector(IReadOnlyList<string> readers, string? activeReader = null)
    {
        this.updatingReaders = true;
        try
        {
            this.ReaderSelectorBox.ItemsSource = readers;
            this.ReaderSelectorBox.SelectedItem = activeReader;
            this.ReaderSelectorBox.Visibility =
                readers.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
        }
        finally
        {
            this.updatingReaders = false;
        }
    }

    private void AutoOpenPinCodesIfNeeded(LocalCardSnapshot snapshot)
    {
        if (!snapshot.OpensPinCodesAutomatically)
        {
            return;
        }

        string? key = snapshot.IdentityKey;
        if (key is null)
        {
            return;
        }

        bool firstSight = !string.Equals(key, this.autoOpenedCardKey, StringComparison.Ordinal);
        this.autoOpenedCardKey = key;
        if (firstSight && !this.pairing && ReferenceEquals(this.Frame.Content, this))
        {
            this.OpenCardPage(snapshot, PreferredTaskFor(snapshot));
        }
    }

    private static PinCodeTask? PreferredTaskFor(LocalCardSnapshot snapshot)
    {
        if (snapshot.LooksUnactivated)
        {
            return null;
        }

        if (snapshot.PukOnLastTry)
        {
            if (snapshot.Pin2RequiresChangeBeforeSigning && snapshot.CanChangePin2)
            {
                return PinCodeTask.ChangePin2;
            }

            return snapshot.CanChangePin1 ? PinCodeTask.ChangePin1 : null;
        }

        if (snapshot.Pin2BelowFloor)
        {
            return PinCodeTask.ResetPin2;
        }

        if (snapshot.Pin1BelowFloor)
        {
            return PinCodeTask.ResetPin1;
        }

        return snapshot.Pin2RequiresChangeBeforeSigning
            ? PinCodeTask.ChangePin2
            : PinCodeTask.ChangePin1;
    }

    private async Task PromptAccessNumberAsync(string reader)
    {
        if (this.pairing || !ReferenceEquals(this.Frame.Content, this))
        {
            return;
        }

        var dialog = new AccessNumberDialog(reader) { XamlRoot = this.XamlRoot };
        this.pairing = true;
        try
        {
            _ = await dialog.ShowAsync();
        }
        finally
        {
            this.pairing = false;
        }

        if (dialog.Primed)
        {
            this.inspectedReaders = null;
            await this.InspectLocalCardOnChangeAsync().ConfigureAwait(true);
        }
    }

    // ---- Document drag/drop, pile management, verification, and signing ----

    private void DocumentDropBox_DragOver(object sender, DragEventArgs args)
    {
        if (!this.documentBusy && args.DataView.Contains(StandardDataFormats.StorageItems))
        {
            args.AcceptedOperation = DataPackageOperation.Copy;
            this.DocumentDropBox.BorderBrush = LookupBrush("AccentFillColorDefaultBrush");
            this.DocumentDropBox.BorderThickness = new Thickness(2);
        }
    }

    private void DocumentDropBox_DragLeave(object sender, DragEventArgs args)
    {
        this.ResetDropOutline();
    }

    private async void DocumentDropBox_Drop(object sender, DragEventArgs args)
    {
        this.ResetDropOutline();
        if (this.documentBusy || !args.DataView.Contains(StandardDataFormats.StorageItems))
        {
            return;
        }

        IReadOnlyList<IStorageItem> items = await args.DataView.GetStorageItemsAsync();
        List<string> paths = [];
        foreach (IStorageItem item in items)
        {
            if (item is StorageFile file && !string.IsNullOrEmpty(file.Path))
            {
                paths.Add(file.Path);
            }
        }

        this.AddDocuments(paths);
    }

    private void ResetDropOutline()
    {
        this.DocumentDropBox.BorderBrush = LookupBrush("ControlStrokeColorDefaultBrush");
        this.DocumentDropBox.BorderThickness = new Thickness(1);
    }

    private async void ChooseDocuments_Click(object sender, RoutedEventArgs args)
    {
        if (this.documentBusy || App.MainWindow is not Window window)
        {
            return;
        }

        FileOpenPicker picker = new()
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
        };
        picker.FileTypeFilter.Add("*");

        IReadOnlyList<StorageFile> files;
        try
        {
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(window));
            files = await picker.PickMultipleFilesAsync();
        }
        catch (Exception error) when (error is COMException or InvalidOperationException)
        {
#if DEBUG
            DevErrorLog.Report("file chooser not opened", error);
#endif
            this.ShowStatusError(Strings.Get("FileChooserNotOpened"));
            return;
        }

        if (files is { Count: > 0 })
        {
            this.AddDocuments(files.Select(file => file.Path).Where(path => path.Length > 0));
        }
    }

    private void ClearDocuments_Click(object sender, RoutedEventArgs args)
    {
        if (this.documentBusy || this.queuedDocuments.Count == 0)
        {
            return;
        }

        this.queuedDocuments.Clear();
        this.selectedFormat = DocumentFormat.Pades;
        this.batchRevision++;
        this.RebuildDocumentPile();
        this.RefreshUi();
    }

    private void FormatRadio_Checked(object sender, RoutedEventArgs args)
    {
        if (this.updatingFormat)
        {
            return;
        }

        DocumentFormat next =
            this.FormatAsicERadio.IsChecked == true ? DocumentFormat.AsicE : DocumentFormat.Pades;
        if (this.AllQueuedArePdfs() && this.selectedFormat != next)
        {
            this.selectedFormat = next;
            this.batchRevision++;
        }
    }

    private void AddDocuments(IEnumerable<string> paths)
    {
        bool changed = false;
        foreach (string path in paths)
        {
            if (!this.queuedDocuments.Contains(path, StringComparer.OrdinalIgnoreCase))
            {
                this.queuedDocuments.Add(path);
                changed = true;
            }
        }

        if (!changed)
        {
            return;
        }

        this.selectedFormat = this.AllQueuedArePdfs() ? DocumentFormat.Pades : DocumentFormat.AsicE;
        this.batchRevision++;
        this.RebuildDocumentPile();
        this.RefreshUi();
    }

    private void RemoveDocument(string path)
    {
        if (this.documentBusy)
        {
            return;
        }

        int removed = this.queuedDocuments.RemoveAll(item =>
            string.Equals(item, path, StringComparison.OrdinalIgnoreCase)
        );
        if (removed == 0)
        {
            return;
        }

        this.selectedFormat = this.AllQueuedArePdfs() ? DocumentFormat.Pades : DocumentFormat.AsicE;
        this.batchRevision++;
        this.RebuildDocumentPile();
        this.RefreshUi();
    }

    private bool AllQueuedArePdfs() =>
        this.queuedDocuments.Count > 0 && this.queuedDocuments.All(IsPdfPath);

    private static bool IsPdfPath(string path) =>
        string.Equals(Path.GetExtension(path), ".pdf", StringComparison.OrdinalIgnoreCase);

    private void RebuildDocumentPile()
    {
        this.DocumentPileList.Children.Clear();
        foreach (string path in this.queuedDocuments)
        {
            string fileName = Path.GetFileName(path);
            if (string.IsNullOrEmpty(fileName))
            {
                fileName = path;
            }

            Grid row = new() { ColumnSpacing = 8 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(
                new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) }
            );
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            FontIcon icon = new()
            {
                Glyph = "\uE8A5",
                FontSize = 14,
                VerticalAlignment = VerticalAlignment.Center,
                Foreground = LookupBrush("TextFillColorSecondaryBrush"),
            };
            TextBlock label = new()
            {
                Text = fileName,
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis,
            };
            ToolTipService.SetToolTip(label, path);
            Grid.SetColumn(label, 1);

            Button removeButton = new()
            {
                Padding = new Thickness(4),
                Background = new SolidColorBrush(Colors.Transparent),
                BorderThickness = new Thickness(0),
                VerticalAlignment = VerticalAlignment.Center,
                Content = new FontIcon { Glyph = "\uE711", FontSize = 12 },
            };
            string removeLabel = Strings.Format("RemoveDocumentFormat", fileName);
            AutomationProperties.SetName(removeButton, removeLabel);
            ToolTipService.SetToolTip(removeButton, removeLabel);
            string capturedPath = path;
            removeButton.Click += (s, e) => this.RemoveDocument(capturedPath);
            Grid.SetColumn(removeButton, 2);

            row.Children.Add(icon);
            row.Children.Add(label);
            row.Children.Add(removeButton);
            this.DocumentPileList.Children.Add(row);
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void click handler terminates the process; errors are surfaced in the status bar."
    )]
    private async void VerifyDocuments_Click(object sender, RoutedEventArgs args)
    {
        if (this.documentBusy || this.queuedDocuments.Count == 0)
        {
            return;
        }

        string[] targets = [.. this.queuedDocuments];
        this.documentBusy = true;
        this.pendingFailure = null;
        this.pendingOutcome = null;
        this.CancelOutcomeAutoClear();
        this.ShowStatusProgress(Strings.Get("VerifyingDocuments"));
        this.RefreshUi();

        StringBuilder reportBuilder = new();
        bool allValid = true;
        try
        {
            foreach (string path in targets)
            {
                ContainerVerifyReport report = await Task.Run(() =>
                        LocalCardService.VerifyContainer(path)
                    )
                    .ConfigureAwait(true);
                string verdictLabel = report.Verdict switch
                {
                    "valid" => Strings.Get("SignatureValid"),
                    "indeterminate" => Strings.Get("SignatureIndeterminate"),
                    _ => Strings.Get("SignatureInvalid"),
                };
                if (!string.Equals(report.Verdict, "valid", StringComparison.Ordinal))
                {
                    allValid = false;
                }

                if (reportBuilder.Length > 0)
                {
                    _ = reportBuilder.Append("\n\n");
                }

                _ = reportBuilder.Append(report.Container);
                _ = reportBuilder.Append(" — ");
                _ = reportBuilder.AppendLine(verdictLabel);
                _ = reportBuilder.Append(report.Report);
            }
        }
        catch (NativeRappException error)
        {
            this.documentBusy = false;
            this.ShowStatusError(error.Message);
            this.RefreshUi();
            return;
        }
        catch (JsonException)
        {
            this.documentBusy = false;
            this.ShowStatusError(Strings.Get("CardServiceResponseUnreadable"));
            this.RefreshUi();
            return;
        }
        catch (Exception error)
        {
#if DEBUG
            DevErrorLog.Report("verify documents failed", error);
#endif
            this.documentBusy = false;
            this.ShowStatusError(error.Message);
            this.RefreshUi();
            return;
        }

        this.documentBusy = false;
        this.RefreshUi();
        await this.ShowVerificationDialogAsync(reportBuilder.ToString(), allValid)
            .ConfigureAwait(true);
    }

    private async Task ShowVerificationDialogAsync(string reportText, bool allValid)
    {
        ScrollViewer viewer = new()
        {
            MaxHeight = 360,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Content = new TextBlock
            {
                Text = reportText,
                FontFamily = new FontFamily("Consolas"),
                IsTextSelectionEnabled = true,
                TextWrapping = TextWrapping.Wrap,
            },
        };
        ContentDialog dialog = new()
        {
            Title = allValid ? Strings.Get("SignatureValid") : Strings.Get("DocumentVerifyTitle"),
            Content = viewer,
            CloseButtonText = Strings.Get("OkAction"),
            XamlRoot = this.XamlRoot,
        };
        _ = await dialog.ShowAsync();
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void click handler terminates the process; errors are surfaced in the status bar."
    )]
    private async void SignDocuments_Click(object sender, RoutedEventArgs args)
    {
        if (this.documentBusy || this.queuedDocuments.Count == 0 || !this.CanSignNow())
        {
            return;
        }

        LocalCardSnapshot? signingCard = this.localCard;
        bool useLocalCard = signingCard is not null;
        string? boundReader = signingCard?.Reader;
        string? boundSerial = signingCard?.Serial;
        ulong capturedRevision = this.batchRevision;
        DocumentFormat format = this.AllQueuedArePdfs()
            ? this.selectedFormat
            : DocumentFormat.AsicE;
        string[] targets = [.. this.queuedDocuments];

        if (useLocalCard && string.IsNullOrEmpty(boundSerial))
        {
            this.ShowStatusError(Strings.Get("CardChangedDuringPrompt"));
            this.RefreshUi();
            return;
        }

        string? enteredPin = null;
        if (useLocalCard)
        {
            enteredPin = await this.PromptForPin2Async(signingCard!).ConfigureAwait(true);
            if (enteredPin is null)
            {
                return;
            }

            // Re-verify the card and document queue did not change while the
            // PIN 2 dialog was open before transmitting any PIN to the card.
            if (
                this.localCard is null
                || !string.Equals(this.localCard.Reader, boundReader, StringComparison.Ordinal)
                || !string.Equals(this.localCard.Serial, boundSerial, StringComparison.Ordinal)
            )
            {
                this.ShowStatusError(Strings.Get("CardChangedDuringPrompt"));
                this.RefreshUi();
                return;
            }

            if (this.batchRevision != capturedRevision)
            {
                this.ShowStatusError(Strings.Get("BatchChangedDuringPrompt"));
                this.RefreshUi();
                return;
            }
        }

        this.documentBusy = true;
        this.pendingFailure = null;
        this.pendingOutcome = null;
        this.CancelOutcomeAutoClear();
        this.ShowStatusProgress(Strings.Get("SigningDocumentProgress"));
        this.RefreshUi();

        List<string> signedPaths = [];
        List<string> failures = [];
        bool needPin2Change = false;
        try
        {
            if (format == DocumentFormat.AsicE)
            {
                DocumentSignReport report = await Task.Run(() =>
                        LocalCardService.SignDocuments(
                            targets,
                            DocumentFormat.AsicE,
                            enteredPin,
                            string.Empty,
                            boundReader,
                            boundSerial
                        )
                    )
                    .ConfigureAwait(true);
                if (report.Verified)
                {
                    signedPaths.AddRange(targets);
                }
                else
                {
                    failures.Add(Strings.Format("SignatureDidNotVerify", report.OutputPath));
                }
            }
            else
            {
                foreach (string pdf in targets)
                {
                    try
                    {
                        DocumentSignReport report = await Task.Run(() =>
                                LocalCardService.SignDocuments(
                                    [pdf],
                                    DocumentFormat.Pades,
                                    enteredPin,
                                    string.Empty,
                                    boundReader,
                                    boundSerial
                                )
                            )
                            .ConfigureAwait(true);
                        if (report.Verified)
                        {
                            signedPaths.Add(pdf);
                        }
                        else
                        {
                            failures.Add(
                                Strings.Format("SignatureDidNotVerify", report.OutputPath)
                            );
                        }
                    }
                    catch (NativeRappException error)
                    {
                        if (
                            string.Equals(
                                error.Code,
                                "pin2_change_required",
                                StringComparison.Ordinal
                            )
                        )
                        {
                            needPin2Change = true;
                        }

                        failures.Add($"{Path.GetFileName(pdf)}: {error.Message}");
                        break;
                    }
                }
            }
        }
        catch (NativeRappException error)
        {
            if (string.Equals(error.Code, "pin2_change_required", StringComparison.Ordinal))
            {
                needPin2Change = true;
            }

            failures.Add(error.Message);
        }
        catch (JsonException)
        {
            failures.Add(Strings.Get("CardServiceResponseUnreadable"));
        }
        catch (Exception error)
        {
#if DEBUG
            DevErrorLog.Report("document signing failed", error);
#endif
            failures.Add(error.Message);
        }
        finally
        {
            this.documentBusy = false;
        }

        if (signedPaths.Count > 0)
        {
            int removed = this.queuedDocuments.RemoveAll(item =>
                signedPaths.Contains(item, StringComparer.OrdinalIgnoreCase)
            );
            if (removed > 0)
            {
                this.selectedFormat = this.AllQueuedArePdfs()
                    ? DocumentFormat.Pades
                    : DocumentFormat.AsicE;
                this.batchRevision++;
                this.RebuildDocumentPile();
            }

            this.pendingOutcome =
                signedPaths.Count == 1
                    ? Strings.Format("DocumentSignedNamed", Path.GetFileName(signedPaths[0]))
                    : Strings.Format("DocumentsSignedCount", signedPaths.Count);
        }

        if (failures.Count > 0)
        {
            this.pendingFailure = needPin2Change
                ? Strings.Get("Pin2ChangeRequiredText")
                : string.Join("\n", failures);
        }

        this.RefreshUi();
        if (this.pendingFailure is null && this.pendingOutcome is not null)
        {
            this.ScheduleOutcomeAutoClear();
        }

        if (failures.Count > 0 && useLocalCard)
        {
            this.inspectedReaders = null;
            await this.CheckLocalCardAsync().ConfigureAwait(true);
        }
    }

    /// <summary>
    /// Modal Signature PIN 2 prompt matching macOS `StatusView+PinPrompt.swift`,
    /// enforcing the inspected card's PIN 2 digit limits and clearing the
    /// password box immediately before returning.
    /// </summary>
    private async Task<string?> PromptForPin2Async(LocalCardSnapshot card)
    {
        int minLength =
            card.Pin2Lengths?.Min
            ?? (card.EstonianCard ? DefaultEstonianPin2MinLength : DefaultFineidPin2MinLength);
        int maxLength = card.Pin2Lengths?.Max ?? DefaultPin2MaxLength;

        PasswordBox pinBox = new()
        {
            MaxLength = maxLength,
            PasswordRevealMode = PasswordRevealMode.Hidden,
            Width = 240,
        };
        AutomationProperties.SetName(pinBox, Strings.Get("EnterSignaturePin2"));

        ContentDialog dialog = new()
        {
            Title = Strings.Get("EnterSignaturePin2"),
            Content = pinBox,
            PrimaryButtonText = Strings.Get("SignActionPlain"),
            CloseButtonText = Strings.Get("CancelAction"),
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = false,
            XamlRoot = this.XamlRoot,
        };

        pinBox.PasswordChanged += (s, e) =>
        {
            string digits = new(pinBox.Password.Where(char.IsAsciiDigit).ToArray());
            if (digits.Length > maxLength)
            {
                digits = digits[..maxLength];
            }

            if (!string.Equals(digits, pinBox.Password, StringComparison.Ordinal))
            {
                pinBox.Password = digits;
                return;
            }

            dialog.IsPrimaryButtonEnabled =
                digits.Length >= minLength && digits.Length <= maxLength;
        };

        dialog.Opened += (s, e) => _ = pinBox.Focus(FocusState.Programmatic);

        try
        {
            ContentDialogResult result = await dialog.ShowAsync();
            if (result != ContentDialogResult.Primary)
            {
                return null;
            }

            string entered = pinBox.Password;
            return entered.Length >= minLength && entered.Length <= maxLength ? entered : null;
        }
        finally
        {
            pinBox.Password = string.Empty;
        }
    }

    private void StatusOkButton_Click(object sender, RoutedEventArgs args)
    {
        this.CancelOutcomeAutoClear();
        if (this.pendingFailure is not null)
        {
            this.pendingFailure = null;
            if (this.pendingOutcome is not null)
            {
                this.ScheduleOutcomeAutoClear();
            }
        }
        else
        {
            this.pendingOutcome = null;
        }

        this.RefreshUi();
    }

    private void ShowStatusProgress(string text)
    {
        this.StatusSpinner.IsActive = true;
        this.StatusSpinner.Visibility = Visibility.Visible;
        this.StatusOutcomeIcon.Visibility = Visibility.Collapsed;
        this.StatusMessageText.Text = text;
        this.StatusMessageText.Foreground = LookupBrush("TextFillColorPrimaryBrush");
        this.StatusOkButton.Visibility = Visibility.Collapsed;
    }

    private void ShowStatusError(string message)
    {
        this.CancelOutcomeAutoClear();
        this.pendingFailure = message;
        this.RefreshUi();
    }

    private void ScheduleOutcomeAutoClear()
    {
        this.CancelOutcomeAutoClear();
        CancellationTokenSource cts = new();
        this.outcomeClearCts = cts;
        _ = this.AutoClearOutcomeAsync(cts.Token);
    }

    private async Task AutoClearOutcomeAsync(CancellationToken token)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(OutcomeAutoClearSeconds), token)
                .ConfigureAwait(true);
            if (!token.IsCancellationRequested && this.pendingFailure is null)
            {
                this.pendingOutcome = null;
                this.RefreshUi();
            }
        }
        catch (TaskCanceledException)
        {
            // Superseded by a newer status or acknowledgement.
        }
    }

    private void CancelOutcomeAutoClear()
    {
        if (this.outcomeClearCts is CancellationTokenSource cts)
        {
            this.outcomeClearCts = null;
            cts.Cancel();
            cts.Dispose();
        }
    }

    private bool SigningBlockedByInitialPin2() =>
        this.localCard is LocalCardSnapshot card
        && card.Pin2RequiresChangeBeforeSigning
        && !card.NeedsRecovery;

    private bool CanSignNow()
    {
        if (this.localCard is LocalCardSnapshot card)
        {
            return card.CanSign;
        }

        return this.remoteHolder is not null;
    }

    private void RefreshUi()
    {
        bool hasStatusMessage =
            this.documentBusy || this.pendingFailure is not null || this.pendingOutcome is not null;

        // Top status / identity box
        this.IdentityContentGrid.Visibility = hasStatusMessage
            ? Visibility.Collapsed
            : Visibility.Visible;
        this.StatusMessageGrid.Visibility = hasStatusMessage
            ? Visibility.Visible
            : Visibility.Collapsed;

        if (this.documentBusy)
        {
            this.StatusSpinner.IsActive = true;
            this.StatusSpinner.Visibility = Visibility.Visible;
            this.StatusOutcomeIcon.Visibility = Visibility.Collapsed;
            this.StatusOkButton.Visibility = Visibility.Collapsed;
        }
        else if (this.pendingFailure is not null)
        {
            this.StatusSpinner.IsActive = false;
            this.StatusSpinner.Visibility = Visibility.Collapsed;
            this.StatusOutcomeIcon.Visibility = Visibility.Collapsed;
            this.StatusMessageText.Text = this.pendingFailure;
            this.StatusMessageText.Foreground = LookupBrush("SystemFillColorCriticalBrush");
            this.StatusOkButton.Visibility = Visibility.Visible;
        }
        else if (this.pendingOutcome is not null)
        {
            this.StatusSpinner.IsActive = false;
            this.StatusSpinner.Visibility = Visibility.Collapsed;
            this.StatusOutcomeIcon.Visibility = Visibility.Visible;
            this.StatusOutcomeIcon.Foreground = LookupBrush("SystemFillColorSuccessBrush");
            this.StatusMessageText.Text = this.pendingOutcome;
            this.StatusMessageText.Foreground = LookupBrush("TextFillColorPrimaryBrush");
            this.StatusOkButton.Visibility = Visibility.Visible;
        }

        // Identity text, icon, and right-hand PIN Codes / Remote Access button
        bool hasLocalReader =
            this.localCard is not null || this.contactlessReaderWithoutCan is not null;
        if (this.localCard is LocalCardSnapshot card && !string.IsNullOrWhiteSpace(card.Person))
        {
            this.IdentityText.Text = card.Person;
            this.IdentityText.Foreground = LookupBrush("TextFillColorPrimaryBrush");
            this.IdentityActionButton.IsEnabled = false;
            this.ForgetIdentityButton.Visibility = Visibility.Collapsed;
        }
        else if (this.contactlessReaderWithoutCan is not null)
        {
            this.IdentityText.Text = Strings.Get("ContactlessAccessNumber");
            this.IdentityText.Foreground = OrangeNoticeBrush;
            this.IdentityActionButton.IsEnabled = true;
            this.ForgetIdentityButton.Visibility = this.hasPairing
                ? Visibility.Visible
                : Visibility.Collapsed;
        }
        else if (this.remoteHolder is not null)
        {
            this.IdentityText.Text = this.remoteHolder;
            this.IdentityText.Foreground = LookupBrush("TextFillColorPrimaryBrush");
            this.IdentityActionButton.IsEnabled = false;
            this.ForgetIdentityButton.Visibility = Visibility.Visible;
        }
        else
        {
            this.IdentityText.Text = Strings.Get("ConnectRemoteReader");
            this.IdentityText.Foreground = LookupBrush("TextFillColorSecondaryBrush");
            this.IdentityActionButton.IsEnabled = true;
            this.ForgetIdentityButton.Visibility = this.hasPairing
                ? Visibility.Visible
                : Visibility.Collapsed;
        }

        bool showPinCodesButton =
            !hasStatusMessage && hasLocalReader && this.localCard?.LooksUnactivated != true;
        bool showRemoteButton = !hasStatusMessage && !hasLocalReader;
        this.PinCodesButton.Visibility = showPinCodesButton
            ? Visibility.Visible
            : Visibility.Collapsed;
        this.RemoteAccessButton.Visibility = showRemoteButton
            ? Visibility.Visible
            : Visibility.Collapsed;

        if (showPinCodesButton)
        {
            if (this.localCard?.NeedsRecovery == true)
            {
                this.PinCodesIcon.Foreground = LookupBrush("SystemFillColorCriticalBrush");
                string desc = Strings.Get("PinNeedsReset");
                ToolTipService.SetToolTip(this.PinCodesButton, desc);
                AutomationProperties.SetHelpText(this.PinCodesButton, desc);
            }
            else if (this.localCard?.Pin2RequiresChangeBeforeSigning == true)
            {
                this.PinCodesIcon.Foreground = OrangeNoticeBrush;
                string desc = Strings.Get("Pin2ChangeRequiredText");
                ToolTipService.SetToolTip(this.PinCodesButton, desc);
                AutomationProperties.SetHelpText(this.PinCodesButton, desc);
            }
            else
            {
                this.PinCodesIcon.Foreground = LookupBrush("TextFillColorPrimaryBrush");
                string desc = Strings.Get("PinCodesTitle");
                ToolTipService.SetToolTip(this.PinCodesButton, desc);
                AutomationProperties.SetHelpText(this.PinCodesButton, desc);
            }
        }

        // EstEID 2025 initial PIN 2 notice box
        bool showPin2Notice = !hasStatusMessage && this.SigningBlockedByInitialPin2();
        this.Pin2NoticeBox.Visibility = showPin2Notice ? Visibility.Visible : Visibility.Collapsed;

        // Document pile, format toggle, and centered action bar
        bool canSign = this.CanSignNow();
        bool hasFiles = this.queuedDocuments.Count > 0;
        this.DropInvitationPanel.Visibility = hasFiles ? Visibility.Collapsed : Visibility.Visible;
        this.DocumentPilePanel.Visibility = hasFiles ? Visibility.Visible : Visibility.Collapsed;
        this.DropInvitationText.Text = Strings.Get(
            canSign ? "DropDocumentsSignOrVerify" : "DropDocumentsVerifyOnly"
        );

        bool showFormatToggle = canSign && this.AllQueuedArePdfs();
        this.FormatPanel.Visibility = showFormatToggle ? Visibility.Visible : Visibility.Collapsed;
        this.updatingFormat = true;
        try
        {
            this.FormatPdfRadio.IsChecked = this.selectedFormat == DocumentFormat.Pades;
            this.FormatAsicERadio.IsChecked = this.selectedFormat == DocumentFormat.AsicE;
        }
        finally
        {
            this.updatingFormat = false;
        }

        this.ActionBar.Visibility = hasFiles ? Visibility.Visible : Visibility.Collapsed;
        this.VerifyActionButton.IsEnabled = hasFiles && !this.documentBusy;
        this.SignActionButton.Visibility = canSign ? Visibility.Visible : Visibility.Collapsed;
        this.SignActionButton.IsEnabled = hasFiles && canSign && !this.documentBusy;
        this.ChooseDocumentsButton.IsEnabled = !this.documentBusy;
        this.AddDocumentsButton.IsEnabled = !this.documentBusy;
        this.ClearDocumentsButton.IsEnabled = !this.documentBusy;
    }

    private static Brush? LookupBrush(string key) =>
        Application.Current.Resources.TryGetValue(key, out object? resource)
        && resource is Brush brush
            ? brush
            : null;

    private void SetBusy(bool busy)
    {
        this.BusyOverlay.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        this.BusyOverlay.IsHitTestVisible = busy;
    }

    private void ShowInfoBar(InfoBarSeverity severity, string message)
    {
        this.StatusInfoBar.Severity = severity;
        this.StatusInfoBar.Message = message;
        this.StatusInfoBar.IsOpen = true;
    }
}
