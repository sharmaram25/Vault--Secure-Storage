using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using Microsoft.Win32;
using Vault.Core;
using Vault.Core.Crypto;
using Vault.Core.Model;
using Vault.Core.Session;
using Vault.Core.Storage;
using Vault.Desktop.Interop;

namespace Vault.Desktop;

public partial class MainWindow : Window
{
    internal const int MinMasterPasswordChars = 12;
    private const string SecretMask = "••••••••••••••••";
    private static readonly TimeSpan RevealDuration = TimeSpan.FromSeconds(20);

    private readonly RollbackAnchorStore _anchors = new(AppPaths.AnchorDirectory);
    private readonly TpmKeyProtector? _tpm;
    private readonly string? _tpmUnavailableReason;
    private readonly DispatcherTimer _tick = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly DispatcherTimer _revealTimer = new() { Interval = RevealDuration };

    private volatile VaultSession? _session;
    private AutoLockTimer? _autoLock;
    private int _lockEpoch;
    private bool _busy;
    private bool _secretRevealed;

    public MainWindow()
    {
        InitializeComponent();
        WindowHardening.Apply(this);

        KdfCombo.SelectedIndex = 1;
        _tpm = TpmKeyProtector.TryCreate(out _tpmUnavailableReason);
        UseTpmCheck.IsChecked = _tpm is not null;
        UseTpmCheck.IsEnabled = _tpm is not null;
        TpmHint.Text = _tpm is not null
            ? "Recommended. A copy of the vault file is then useless on any other PC. You will get a one-time recovery code for when the TPM is unavailable."
            : "No usable TPM was found on this PC, so the vault will be protected by the master password only.";
        VaultPathBox.Text = AppPaths.LoadLastVaultPath();

        _tick.Tick += OnTick;
        _revealTimer.Tick += (_, _) => HideSecret();
        SecureClipboard.StateChanged += (_, _) => UpdateClipboardStatus();

        Loaded += OnLoaded;
        Closed += OnClosed;
        StateChanged += OnWindowStateChanged;
    }

    private VaultEntry? SelectedEntry => (EntriesList.SelectedItem as EntryItem)?.Entry;

    private TimeSpan ClipboardClearDelay => TimeSpan.FromSeconds(_session?.Settings.ClipboardClearSeconds ?? VaultSettings.Default.ClipboardClearSeconds);

    // ------------------------------------------------------------------ lifecycle & auto-lock

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        InputManager.Current.PreProcessInput += OnPreProcessInput;
        SystemEvents.SessionSwitch += OnSessionSwitch;
        SystemEvents.PowerModeChanged += OnPowerModeChanged;
        _tick.Start();
        UpdateModeForPath();
        FocusPasswordField();
    }

    private void OnClosed(object? sender, EventArgs e)
    {
        InputManager.Current.PreProcessInput -= OnPreProcessInput;
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        SystemEvents.PowerModeChanged -= OnPowerModeChanged;
        _tick.Stop();
        LockVault(null);
    }

    private void OnPreProcessInput(object sender, PreProcessInputEventArgs e)
    {
        if (e.StagingItem.Input is KeyboardEventArgs or MouseEventArgs or TextCompositionEventArgs or StylusEventArgs or TouchEventArgs)
        {
            _autoLock?.RegisterActivity();
        }
    }

    private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.SessionLogoff or
            SessionSwitchReason.ConsoleDisconnect or SessionSwitchReason.RemoteDisconnect)
        {
            WipeFromAnyThread();
            Dispatcher.BeginInvoke(() => LockVault("Locked because Windows was locked or disconnected."));
        }
    }

    private void OnPowerModeChanged(object sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Suspend)
        {
            // Wipe synchronously on the event thread so keys are gone before the machine sleeps or hibernates.
            WipeFromAnyThread();
            Dispatcher.BeginInvoke(() => LockVault("Locked because the computer went to sleep."));
        }
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        if (WindowState == WindowState.Minimized && _session?.Settings.LockOnMinimize == true)
        {
            LockVault("Locked when the window was minimised.");
        }
    }

    private void OnTick(object? sender, EventArgs e)
    {
        if (_session is null || _autoLock is null)
        {
            return;
        }

        if (_autoLock.IsExpired)
        {
            LockVault($"Locked after {FormatDuration(_autoLock.Timeout)} of inactivity.");
            return;
        }

        TimeSpan remaining = _autoLock.Remaining;
        AutoLockText.Text = $"Auto-lock in {(int)remaining.TotalMinutes}:{remaining.Seconds:00}";
        UpdateClipboardStatus();
    }

    /// <summary>Thread-safe: wipes key material immediately. UI cleanup happens in <see cref="LockVault"/>.</summary>
    internal void WipeFromAnyThread() => _session?.Lock();

    /// <summary>Locks the vault, wipes everything and returns to the lock screen. Idempotent.</summary>
    internal void LockVault(string? reason)
    {
        _lockEpoch++;
        VaultSession? session = _session;
        _session = null;
        _autoLock = null;

        foreach (Window owned in OwnedWindows.Cast<Window>().ToList())
        {
            owned.Close();
        }

        session?.Lock();
        SecureClipboard.ClearIfOwned(WindowHardening.HandleOf(this));

        HideSecret();
        HideNotes();
        DetailUsername.Clear();
        DetailUrl.Clear();
        DetailTitle.Text = string.Empty;
        EntriesList.ItemsSource = null;
        SearchBox.Clear();
        AutoLockText.Text = ClipboardText.Text = IntegrityText.Text = string.Empty;

        VaultPanel.Visibility = Visibility.Collapsed;
        LockPanel.Visibility = Visibility.Visible;
        if (session is not null || reason is not null)
        {
            ShowLockMessage(reason ?? "Locked.", isError: false);
        }

        UpdateModeForPath();
        FocusPasswordField();

        // Revealed values and list strings are unreachable now; ask the GC to reclaim them promptly.
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
    }

    // ------------------------------------------------------------------ lock screen

    private void VaultPathBox_TextChanged(object sender, TextChangedEventArgs e) => UpdateModeForPath();

    private void UpdateModeForPath()
    {
        bool exists;
        bool needsHardwareKey = false;
        try
        {
            // Validate first: never touch a UNC or network path, even just to check that it exists.
            string path = LocalPathPolicy.Normalize(VaultPathBox.Text);
            exists = File.Exists(path);
            needsHardwareKey = exists && VaultSession.Inspect(path).RequiresHardwareKey;
        }
        catch (Exception ex) when (ex is VaultException or IOException or UnauthorizedAccessException)
        {
            exists = true; // show the unlock form; the error is reported when the user acts
        }

        RecoveryPanel.Visibility = needsHardwareKey ? Visibility.Visible : Visibility.Collapsed;

        UnlockSection.Visibility = exists ? Visibility.Visible : Visibility.Collapsed;
        CreateSection.Visibility = exists ? Visibility.Collapsed : Visibility.Visible;
    }

    private void FocusPasswordField()
    {
        if (LockPanel.Visibility != Visibility.Visible)
        {
            return;
        }

        if (UnlockSection.Visibility == Visibility.Visible)
        {
            UnlockPasswordBox.Focus();
        }
        else
        {
            NewPasswordBox.Focus();
        }
    }

    private void Browse_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Choose a vault file, or type a new name to create one",
            Filter = "Vault files (*.vault)|*.vault|All files (*.*)|*.*",
            CheckFileExists = false,
            FileName = Path.GetFileName(VaultPathBox.Text),
        };

        string? directory = SafeDirectoryOf(VaultPathBox.Text);
        if (directory is not null && Directory.Exists(directory))
        {
            dialog.InitialDirectory = directory;
        }

        if (dialog.ShowDialog(this) == true)
        {
            string path = dialog.FileName;
            if (string.IsNullOrEmpty(Path.GetExtension(path)))
            {
                path += ".vault";
            }

            VaultPathBox.Text = path;
        }
    }

    private void UnlockPasswordBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            Unlock_Click(sender, e);
        }
    }

    private void ConfirmPasswordBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            Create_Click(sender, e);
        }
    }

    private async void Unlock_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || !TryGetVaultPath(out string path))
        {
            return;
        }

        if (PasswordInput.Length(UnlockPasswordBox) == 0)
        {
            ShowLockMessage("Enter your master password.", isError: true);
            return;
        }

        SecureBuffer password = PasswordInput.ReadUtf8(UnlockPasswordBox);
        SecureBuffer recovery = PasswordInput.ReadUtf8(RecoveryBox);
        UnlockPasswordBox.Clear();
        RecoveryBox.Clear();
        int epoch = _lockEpoch;
        SetBusy(true, "Deriving key with Argon2id…");
        try
        {
            VaultSession session = await Task.Run(() =>
            {
                using (password)
                using (recovery)
                {
                    return VaultSession.Open(path, password.ReadOnlySpan, _anchors, hardwareKey: _tpm, recoveryCode: recovery.ReadOnlySpan);
                }
            });

            if (session.Integrity.RequiresConfirmation)
            {
                SetBusy(false, null);
                MessageBoxResult answer = MessageBox.Show(
                    this,
                    session.Integrity.Explanation + "\n\nOpen this vault anyway?",
                    "Vault integrity warning",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning,
                    MessageBoxResult.No);

                if (answer != MessageBoxResult.Yes)
                {
                    session.Lock();
                    ShowLockMessage("The vault was not opened.", isError: true);
                    return;
                }

                session.AcknowledgeIntegrityWarning();
            }

            if (session.UnlockedWithRecoveryCode && _tpm is not null &&
                MessageBox.Show(this, "You unlocked with the recovery code. Bind the vault to this PC's TPM now, so the TPM unlocks it from now on? (The recovery code stays valid.)",
                    "TPM second factor", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
            {
                SetBusy(true, "Creating a key in this PC's TPM…");
                await Task.Run(() => session.RebindHardwareKey(_tpm));
            }

            EnterUnlocked(session, path, epoch);
        }
        catch (Exception ex) when (IsExpected(ex))
        {
            ShowLockMessage(ex.Message, isError: true);
        }
        finally
        {
            SetBusy(false, null);
            FocusPasswordField();
        }
    }

    private async void Create_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || !TryGetVaultPath(out string path))
        {
            return;
        }

        if (PasswordInput.Length(NewPasswordBox) < MinMasterPasswordChars)
        {
            ShowLockMessage($"Use at least {MinMasterPasswordChars} characters for the master password.", isError: true);
            return;
        }

        SecureBuffer password = PasswordInput.ReadUtf8(NewPasswordBox);
        using (SecureBuffer confirm = PasswordInput.ReadUtf8(ConfirmPasswordBox))
        {
            if (!CryptographicOperations.FixedTimeEquals(password.ReadOnlySpan, confirm.ReadOnlySpan))
            {
                password.Dispose();
                ShowLockMessage("The two passwords do not match.", isError: true);
                return;
            }
        }

        NewPasswordBox.Clear();
        ConfirmPasswordBox.Clear();
        KdfParameters kdf = KdfCombo.SelectedIndex switch
        {
            0 => KdfParameters.Standard,
            2 => KdfParameters.Paranoid,
            _ => KdfParameters.Strong,
        };

        int epoch = _lockEpoch;
        TpmKeyProtector? tpm = UseTpmCheck.IsChecked == true ? _tpm : null;
        SetBusy(true, tpm is null ? $"Creating vault ({kdf})…" : $"Creating a TPM key and the vault ({kdf})…");
        try
        {
            VaultSession session = await Task.Run(() =>
            {
                using (password)
                {
                    return VaultSession.Create(path, password.ReadOnlySpan, kdf, _anchors, hardwareKey: tpm);
                }
            });

            SetBusy(false, null);
            RecoveryCodeWindow.ShowOnce(this, session.TakeNewRecoveryCode());
            EnterUnlocked(session, path, epoch);
        }
        catch (Exception ex) when (IsExpected(ex))
        {
            ShowLockMessage(ex.Message, isError: true);
        }
        finally
        {
            SetBusy(false, null);
        }
    }

    private void EnterUnlocked(VaultSession session, string path, int epoch)
    {
        // A lock request (Win+L, sleep, window closing) arrived while we were deriving the key: discard.
        if (epoch != _lockEpoch || !IsLoaded)
        {
            session.Lock();
            return;
        }

        _session = session;
        _autoLock = new AutoLockTimer(TimeSpan.FromSeconds(session.Settings.AutoLockSeconds));
        AppPaths.SaveLastVaultPath(path);

        LockStatusText.Text = string.Empty;
        LockPanel.Visibility = Visibility.Collapsed;
        VaultPanel.Visibility = Visibility.Visible;
        RefreshEntries(null);
        UpdateStatusBar();
        SearchBox.Focus();
    }

    private bool TryGetVaultPath(out string path)
    {
        try
        {
            path = LocalPathPolicy.Normalize(VaultPathBox.Text);
            return true;
        }
        catch (VaultPathException ex)
        {
            path = string.Empty;
            ShowLockMessage(ex.Message, isError: true);
            return false;
        }
    }

    private void SetBusy(bool busy, string? message)
    {
        _busy = busy;
        BusyBar.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        UnlockButton.IsEnabled = CreateButton.IsEnabled = BrowseButton.IsEnabled = VaultPathBox.IsEnabled = !busy;
        UnlockPasswordBox.IsEnabled = NewPasswordBox.IsEnabled = ConfirmPasswordBox.IsEnabled = KdfCombo.IsEnabled = RecoveryBox.IsEnabled = !busy;
        UseTpmCheck.IsEnabled = !busy && _tpm is not null;
        if (message is not null)
        {
            ShowLockMessage(message, isError: false);
        }
    }

    private void ShowLockMessage(string message, bool isError)
    {
        LockStatusText.Text = message;
        LockStatusText.SetResourceReference(TextBlock.ForegroundProperty, isError ? "SystemFillColorCriticalBrush" : "TextFillColorSecondaryBrush");
    }

    // ------------------------------------------------------------------ vault view

    private void RefreshEntries(Guid? selectId)
    {
        if (_session is null)
        {
            return;
        }

        string query = SearchBox.Text.Trim();
        IReadOnlyList<VaultEntry> all = _session.Entries;
        List<EntryItem> items = all
            .Where(e => query.Length == 0 ||
                        e.Title.Contains(query, StringComparison.CurrentCultureIgnoreCase) ||
                        e.Username.Contains(query, StringComparison.CurrentCultureIgnoreCase) ||
                        e.Url.Contains(query, StringComparison.CurrentCultureIgnoreCase))
            .OrderBy(e => e.Title, StringComparer.CurrentCultureIgnoreCase)
            .Select(e => new EntryItem(e))
            .ToList();

        EntriesList.ItemsSource = items;
        EmptyText.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        EmptyText.Text = all.Count == 0
            ? "Your vault is empty.\nAdd a password, an API key or a secure note."
            : "Nothing matches your search.";

        EntryItem? toSelect = selectId is { } id ? items.FirstOrDefault(i => i.Entry.Id == id) : null;
        EntriesList.SelectedItem = toSelect;
        if (toSelect is not null)
        {
            EntriesList.ScrollIntoView(toSelect);
        }

        ShowDetail(toSelect?.Entry);
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => RefreshEntries(SelectedEntry?.Id);

    private void EntriesList_SelectionChanged(object sender, SelectionChangedEventArgs e) => ShowDetail(SelectedEntry);

    private void EntriesList_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (SelectedEntry is { } entry)
        {
            OpenEditor(entry, entry.Kind);
        }
    }

    private void ShowDetail(VaultEntry? entry)
    {
        HideSecret();
        HideNotes();
        NoSelectionText.Visibility = entry is null ? Visibility.Visible : Visibility.Collapsed;
        DetailPanel.Visibility = entry is null ? Visibility.Collapsed : Visibility.Visible;
        if (entry is null)
        {
            return;
        }

        bool isApiKey = entry.Kind == EntryKind.ApiKey;
        DetailKind.Text = EntryItem.KindName(entry.Kind).ToUpperInvariant();
        DetailTitle.Text = entry.Title;

        UsernameRow.Visibility = entry.Username.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        UsernameLabel.Text = isApiKey ? "Account / key name" : "Username";
        DetailUsername.Text = entry.Username;

        UrlRow.Visibility = entry.Url.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        UrlLabel.Text = isApiKey ? "Service / endpoint" : "Website";
        DetailUrl.Text = entry.Url;

        SecretRow.Visibility = entry.HasSecret ? Visibility.Visible : Visibility.Collapsed;
        SecretLabel.Text = isApiKey ? "API key" : "Password";

        NotesRow.Visibility = entry.HasNotes ? Visibility.Visible : Visibility.Collapsed;
        NotesLabel.Text = entry.Kind == EntryKind.Note ? "Note" : "Notes";

        DetailDates.Text = $"Created {entry.Created.LocalDateTime:g}   ·   Updated {entry.Updated.LocalDateTime:g}";
    }

    private void Reveal_Click(object sender, RoutedEventArgs e)
    {
        if (_secretRevealed)
        {
            HideSecret();
            return;
        }

        WithEntry(entry =>
        {
            using SecureBuffer secret = _session!.RevealSecret(entry);
            DetailSecret.Text = Encoding.UTF8.GetString(secret.ReadOnlySpan);
            _secretRevealed = true;
            RevealButton.Content = "Hide";
            _revealTimer.Stop();
            _revealTimer.Start();
        });
    }

    private void HideSecret()
    {
        _revealTimer.Stop();
        _secretRevealed = false;
        DetailSecret.Text = SecretMask;
        RevealButton.Content = "Reveal";
    }

    private void ShowNotes_Click(object sender, RoutedEventArgs e)
    {
        if (DetailNotes.Text.Length > 0)
        {
            HideNotes();
            return;
        }

        WithEntry(entry =>
        {
            using SecureBuffer notes = _session!.RevealNotes(entry);
            DetailNotes.Text = Encoding.UTF8.GetString(notes.ReadOnlySpan);
            ShowNotesButton.Content = "Hide";
        });
    }

    private void HideNotes()
    {
        DetailNotes.Clear();
        ShowNotesButton.Content = "Show";
    }

    private void CopySecret_Click(object sender, RoutedEventArgs e) => WithEntry(entry =>
    {
        using SecureBuffer secret = _session!.RevealSecret(entry);
        SecureClipboard.CopyUtf8(WindowHardening.HandleOf(this), secret.ReadOnlySpan, ClipboardClearDelay);
    });

    private void CopyUsername_Click(object sender, RoutedEventArgs e) =>
        WithEntry(entry => SecureClipboard.CopyText(WindowHardening.HandleOf(this), entry.Username, ClipboardClearDelay));

    private void CopyUrl_Click(object sender, RoutedEventArgs e) =>
        WithEntry(entry => SecureClipboard.CopyText(WindowHardening.HandleOf(this), entry.Url, ClipboardClearDelay));

    private void AddPassword_Click(object sender, RoutedEventArgs e) => OpenEditor(null, EntryKind.Password);

    private void AddApiKey_Click(object sender, RoutedEventArgs e) => OpenEditor(null, EntryKind.ApiKey);

    private void AddNote_Click(object sender, RoutedEventArgs e) => OpenEditor(null, EntryKind.Note);

    private void Edit_Click(object sender, RoutedEventArgs e) => WithEntry(entry => OpenEditor(entry, entry.Kind));

    private void OpenEditor(VaultEntry? entry, EntryKind kind)
    {
        VaultSession? session = _session;
        if (session is null)
        {
            return;
        }

        HideSecret();
        HideNotes();
        var editor = new EntryEditorWindow(session, entry, kind) { Owner = this };
        if (editor.ShowDialog() == true && ReferenceEquals(session, _session))
        {
            RefreshEntries(editor.SavedEntry?.Id);
            UpdateStatusBar();
        }
    }

    private void Delete_Click(object sender, RoutedEventArgs e) => WithEntry(entry =>
    {
        VaultSession session = _session!;
        MessageBoxResult answer = MessageBox.Show(
            this, $"Delete \"{entry.Title}\"? This cannot be undone.", "Delete item",
            MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);

        // The vault may have auto-locked while the dialog was open.
        if (answer == MessageBoxResult.Yes && ReferenceEquals(session, _session))
        {
            session.DeleteEntry(entry);
            RefreshEntries(null);
            UpdateStatusBar();
        }
    });

    private void Settings_Click(object sender, RoutedEventArgs e)
    {
        VaultSession? session = _session;
        if (session is null)
        {
            return;
        }

        if (new SettingsWindow(session, _tpm, _tpmUnavailableReason) { Owner = this }.ShowDialog() == true && ReferenceEquals(session, _session) && _autoLock is not null)
        {
            _autoLock.Timeout = TimeSpan.FromSeconds(session.Settings.AutoLockSeconds);
            _autoLock.RegisterActivity();
            UpdateStatusBar();
        }
    }

    private void ChangePassword_Click(object sender, RoutedEventArgs e)
    {
        VaultSession? session = _session;
        if (session is null)
        {
            return;
        }

        if (new ChangePasswordWindow(session) { Owner = this }.ShowDialog() == true && ReferenceEquals(session, _session))
        {
            UpdateStatusBar();
            MessageBox.Show(this, "The master password was changed and the vault re-encrypted.", "Vault", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void Lock_Click(object sender, RoutedEventArgs e) => LockVault("Locked.");

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (Keyboard.Modifiers != ModifierKeys.Control || _session is null)
        {
            return;
        }

        switch (e.Key)
        {
            case Key.L:
                LockVault("Locked.");
                e.Handled = true;
                break;
            case Key.F:
                SearchBox.Focus();
                SearchBox.SelectAll();
                e.Handled = true;
                break;
            case Key.N:
                OpenEditor(null, EntryKind.Password);
                e.Handled = true;
                break;
        }
    }

    private void UpdateStatusBar()
    {
        if (_session is not { } session)
        {
            return;
        }

        IntegrityReport integrity = session.Integrity;
        string status = integrity.Acknowledged ? $"Accepted after warning: {integrity.Summary}" : integrity.Summary;
        if (integrity.AnchorError is not null)
        {
            status += " · rollback anchor not updated: " + integrity.AnchorError;
        }

        if (session.HasHardwareKey)
        {
            status += "   ·   TPM second factor";
        }

        IntegrityText.Text = $"{status}   ·   saved {session.LastSavedAt.LocalDateTime:g}   ·   {session.Kdf}   ·   {session.FilePath}";
        IntegrityText.ToolTip = IntegrityText.Text;
        IntegrityText.SetResourceReference(
            TextBlock.ForegroundProperty,
            integrity.Status is IntegrityStatus.Verified or IntegrityStatus.FirstSeenOnThisDevice && integrity.AnchorError is null
                ? "TextFillColorTertiaryBrush"
                : "SystemFillColorCautionBrush");
    }

    private void UpdateClipboardStatus()
    {
        TimeSpan left = SecureClipboard.TimeUntilClear;
        ClipboardText.Text = left > TimeSpan.Zero ? $"Clipboard clears in {Math.Ceiling(left.TotalSeconds):0} s" : string.Empty;
    }

    /// <summary>Runs an action on the selected entry; vault and I/O errors are shown instead of crashing.</summary>
    private void WithEntry(Action<VaultEntry> action)
    {
        if (_session is null || SelectedEntry is not { } entry)
        {
            return;
        }

        try
        {
            action(entry);
        }
        catch (Exception ex) when (IsExpected(ex))
        {
            ShowError(ex);
        }
    }

    private void ShowError(Exception ex)
    {
        MessageBox.Show(this, ex.Message, "Vault", MessageBoxButton.OK, MessageBoxImage.Error);
        if (ex is VaultConcurrencyException or VaultLockedException)
        {
            LockVault(ex.Message);
        }
    }

    internal static bool IsExpected(Exception ex) =>
        ex is VaultException or IOException or UnauthorizedAccessException or InsufficientMemoryException
            or ArgumentException or System.ComponentModel.Win32Exception;

    private static string FormatDuration(TimeSpan span) =>
        span.TotalMinutes >= 1 ? $"{span.TotalMinutes:0.#} min" : $"{span.TotalSeconds:0} s";

    private static string? SafeDirectoryOf(string path)
    {
        try
        {
            return Path.GetDirectoryName(LocalPathPolicy.Normalize(path));
        }
        catch (VaultPathException)
        {
            return null;
        }
    }
}
