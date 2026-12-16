using System.Windows;
using System.Windows.Threading;
using Vault.Core.Crypto;
using Vault.Desktop.Interop;

namespace Vault.Desktop;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Harden the process before any crypto library is loaded or any secret is handled.
        ProcessHardening.Apply();

        bool selfTestOnly = e.Args.Contains("--self-test", StringComparer.OrdinalIgnoreCase);
        try
        {
            CryptoSelfTest.Run();
        }
        catch (Exception ex)
        {
            if (!selfTestOnly)
            {
                MessageBox.Show(
                    $"The cryptographic self-test failed, so Vault will not run.\n\n{ex.GetType().Name}: {ex.Message}",
                    "Vault", MessageBoxButton.OK, MessageBoxImage.Error);
            }

            Shutdown(2);
            return;
        }

        if (selfTestOnly)
        {
            // Exit code 0 = hardening applied (see Settings for details) and every crypto self-test passed.
            Shutdown(ProcessHardening.Status.Contains('✗') ? 1 : 0);
            return;
        }

        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += (_, _) => (MainWindow as MainWindow)?.WipeFromAnyThread();
        TaskScheduler.UnobservedTaskException += (_, args) => args.SetObserved();

        var window = new MainWindow();
        MainWindow = window;
        window.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SecureClipboard.ClearIfOwned();
        base.OnExit(e);
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        // Fail closed: wipe keys and decrypted data first, then report.
        e.Handled = true;
        (MainWindow as MainWindow)?.LockVault("Locked after an unexpected error.");
        SecureClipboard.ClearIfOwned();
        MessageBox.Show(
            $"An unexpected error occurred, so the vault was locked.\n\n{e.Exception.GetType().Name}: {e.Exception.Message}",
            "Vault", MessageBoxButton.OK, MessageBoxImage.Error);
    }
}
