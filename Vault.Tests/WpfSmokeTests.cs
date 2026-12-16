using System.Runtime.ExceptionServices;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Vault.Core.Model;
using Vault.Core.Session;
using Vault.Desktop;

namespace Vault.Tests;

/// <summary>
/// Loads every window's XAML against the real application resources (catches broken bindings, missing
/// resources and control names at test time rather than at runtime). Set VAULT_RENDER_DIR to also write PNG
/// renders of each window, which is useful for reviewing layout (the live windows are excluded from screen capture).
/// </summary>
public class WpfSmokeTests
{
    [Fact]
    public void All_windows_load_and_render()
    {
        using var fx = new VaultFixture();
        using VaultSession session = fx.Create();
        VaultEntry entry = session.AddEntry(VaultFixture.Draft("GitHub", "ghp_secret", "recovery codes", EntryKind.ApiKey, "octocat", "https://api.github.com"));
        string? renderDir = Environment.GetEnvironmentVariable("VAULT_RENDER_DIR");

        RunOnSta(() =>
        {
            var app = new App();
            app.InitializeComponent();

            Render(new MainWindow(), 1060, 700, renderDir, "main-locked.png");
            Render(new EntryEditorWindow(session, entry, entry.Kind), 580, 860, renderDir, "editor.png");
            Render(new EntryEditorWindow(session, null, EntryKind.Note), 580, 760, renderDir, "editor-note.png");
            Render(new SettingsWindow(session), 460, 520, renderDir, "settings.png");
            Render(new ChangePasswordWindow(session), 460, 560, renderDir, "change-password.png");
            Render(new SecondFactorWindow(session, new FakeHardwareKey(), null), 500, 420, renderDir, "second-factor.png");
            using (var code = Vault.Core.Crypto.RecoveryCode.Format(new byte[20]))
            {
                Render(new RecoveryCodeWindow(code), 560, 420, renderDir, "recovery-code.png");
            }

            app.Shutdown();
        });
    }

    private static void Render(Window window, int width, int height, string? directory, string fileName)
    {
        var root = (FrameworkElement)window.Content;
        root.Measure(new Size(width, height));
        root.Arrange(new Rect(0, 0, width, height));
        root.UpdateLayout();
        Assert.True(root.ActualWidth > 0 && root.ActualHeight > 0);

        if (directory is null)
        {
            return;
        }

        var surface = new DrawingVisual();
        using (DrawingContext dc = surface.RenderOpen())
        {
            dc.DrawRectangle(window.Background ?? Brushes.White, null, new Rect(0, 0, width, height));
            dc.DrawRectangle(new VisualBrush(root), null, new Rect(0, 0, width, height));
        }

        var bitmap = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(surface);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        Directory.CreateDirectory(directory);
        using FileStream file = File.Create(Path.Combine(directory, fileName));
        encoder.Save(file);
    }

    private static void RunOnSta(Action action)
    {
        ExceptionDispatchInfo? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                failure = ExceptionDispatchInfo.Capture(ex);
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        failure?.Throw();
    }
}
