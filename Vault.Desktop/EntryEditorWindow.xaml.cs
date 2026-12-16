using System.Text;
using System.Windows;
using System.Windows.Controls;
using Vault.Core.Crypto;
using Vault.Core.Model;
using Vault.Core.Security;
using Vault.Core.Session;
using Vault.Desktop.Interop;

namespace Vault.Desktop;

/// <summary>
/// Create or edit an entry. The secret field is a <see cref="PasswordBox"/> that is never pre-filled (doing so
/// would need a managed string): leaving it empty keeps the stored secret. Generated passwords go straight into
/// guarded memory and are sealed on save without being displayed.
/// </summary>
public partial class EntryEditorWindow : Window
{
    private readonly VaultSession _session;
    private readonly VaultEntry? _entry;
    private SecureBuffer? _generated;
    private bool _suppressSecretChanged;

    public EntryEditorWindow(VaultSession session, VaultEntry? entry, EntryKind kind)
    {
        InitializeComponent();
        WindowHardening.Apply(this);
        _session = session;
        _entry = entry;

        Title = entry is null ? $"New {EntryItem.KindName(kind).ToLowerInvariant()}" : $"Edit {entry.Title}";
        KindCombo.SelectedIndex = (int)(entry?.Kind ?? kind) - 1;

        if (entry is not null)
        {
            TitleBox.Text = entry.Title;
            UsernameBox.Text = entry.Username;
            UrlBox.Text = entry.Url;
            if (entry.HasNotes)
            {
                using SecureBuffer notes = session.RevealNotes(entry);
                NotesBox.Text = Encoding.UTF8.GetString(notes.ReadOnlySpan);
            }
        }

        ResetSecretHint();
        Loaded += (_, _) => TitleBox.Focus();
        Closed += (_, _) =>
        {
            _generated?.Dispose();
            _generated = null;
            SecretBox.Clear();
            NotesBox.Clear();
        };
    }

    public VaultEntry? SavedEntry { get; private set; }

    private EntryKind SelectedKind => (EntryKind)(KindCombo.SelectedIndex + 1);

    private void KindCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        EntryKind kind = SelectedKind;
        bool isNote = kind == EntryKind.Note;
        UsernamePanel.Visibility = UrlPanel.Visibility = SecretPanel.Visibility = isNote ? Visibility.Collapsed : Visibility.Visible;
        UsernameLabel.Text = kind == EntryKind.ApiKey ? "Account / key name" : "Username";
        UrlLabel.Text = kind == EntryKind.ApiKey ? "Service / endpoint" : "Website";
        SecretLabel.Text = kind == EntryKind.ApiKey ? "API key" : "Password";
        NotesLabel.Text = isNote ? "Note (encrypted)" : "Notes (encrypted)";
        NotesBox.Height = isNote ? 320 : 150;
    }

    private void Generate_Click(object sender, RoutedEventArgs e)
    {
        ErrorText.Text = string.Empty;
        if (!int.TryParse(LengthBox.Text, out int length) || length is < PasswordGenerator.MinLength or > PasswordGenerator.MaxLength)
        {
            ErrorText.Text = $"Length must be {PasswordGenerator.MinLength}–{PasswordGenerator.MaxLength}.";
            return;
        }

        CharacterClasses classes =
            (LowerCheck.IsChecked == true ? CharacterClasses.Lowercase : 0) |
            (UpperCheck.IsChecked == true ? CharacterClasses.Uppercase : 0) |
            (DigitsCheck.IsChecked == true ? CharacterClasses.Digits : 0) |
            (SymbolsCheck.IsChecked == true ? CharacterClasses.Symbols : 0);
        if (classes == CharacterClasses.None)
        {
            ErrorText.Text = "Select at least one character set.";
            return;
        }

        _generated?.Dispose();
        _generated = PasswordGenerator.Generate(length, classes);

        _suppressSecretChanged = true;
        SecretBox.Clear();
        _suppressSecretChanged = false;

        double bits = PasswordGenerator.EstimateEntropyBits(length, classes);
        SecretHint.Text = $"Generated a random {length}-character value (about {bits:0} bits). It is saved when you click Save; " +
                          "reveal or copy it from the item afterwards. Typing in the box replaces it.";
    }

    private void SecretBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (_suppressSecretChanged || _generated is null || PasswordInput.Length(SecretBox) == 0)
        {
            return;
        }

        _generated.Dispose();
        _generated = null;
        ResetSecretHint();
    }

    private void ResetSecretHint() =>
        SecretHint.Text = _entry?.HasSecret == true
            ? "Leave empty to keep the current value. The stored value is never pre-filled here."
            : "Type or paste a value, or generate a random one.";

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        ErrorText.Text = string.Empty;
        EntryKind kind = SelectedKind;
        bool isNote = kind == EntryKind.Note;

        using var draft = new EntryDraft
        {
            Kind = kind,
            Title = TitleBox.Text,
            Username = isNote ? string.Empty : UsernameBox.Text,
            Url = isNote ? string.Empty : UrlBox.Text,
            NewNotes = PasswordInput.Utf8(NotesBox.Text), // empty removes notes
        };

        if (!isNote && PasswordInput.Length(SecretBox) > 0)
        {
            draft.NewSecret = PasswordInput.ReadUtf8(SecretBox);
        }
        else if (!isNote && _generated is not null)
        {
            draft.NewSecret = _generated; // ownership moves to the draft, which wipes it
            _generated = null;
        }

        try
        {
            if (_entry is null)
            {
                SavedEntry = _session.AddEntry(draft);
            }
            else
            {
                _session.UpdateEntry(_entry, draft);
                SavedEntry = _entry;
            }

            DialogResult = true;
        }
        catch (Exception ex) when (MainWindow.IsExpected(ex))
        {
            ErrorText.Text = ex.Message;
            ResetSecretHint();
        }
    }
}
