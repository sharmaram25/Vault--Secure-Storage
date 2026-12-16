using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using Vault.Core.Crypto;

namespace Vault.Desktop.Interop;

/// <summary>
/// Process-level defences, applied once at start-up. Each step is best-effort and reported in
/// <see cref="Status"/> (shown in Settings), so a failure degrades protection visibly instead of crashing.
/// </summary>
internal static unsafe class ProcessHardening
{
    // PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION: enough for Task Manager to show and
    // end the process; deliberately excludes PROCESS_VM_READ/VM_WRITE/VM_OPERATION, CREATE_THREAD, DUP_HANDLE,
    // SET_INFORMATION and WRITE_DAC.
    private const int RestrictedRights = 0x0001 | 0x00100000 | 0x1000;
    private const int AllAccess = 0x001FFFFF;

    private static readonly List<string> Results = [];

    public static string Status => Results.Count == 0 ? "not applied" : string.Join("; ", Results);

    public static void Apply()
    {
        Step("crash reports kept local", KeepCrashDataLocal);
        Step("safe DLL search order", () => NativeMethods.SetDefaultDllDirectories(NativeMethods.LOAD_LIBRARY_SEARCH_DEFAULT_DIRS));
        Step("no remote/low-integrity DLLs", BlockUntrustedImages);
        Step("legacy injection points disabled", DisableExtensionPoints);
        Step("memory closed to other processes", RestrictProcessDacl);
    }

    private static void Step(string name, Func<bool> action)
    {
        bool ok;
        try
        {
            ok = action();
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or InvalidOperationException or ArgumentException)
        {
            Debug.WriteLine($"{name}: {ex.Message}");
            ok = false;
        }

        Results.Add(ok ? name + " ✓" : name + " ✗");
    }

    /// <summary>
    /// Windows Error Reporting can upload crash reports, including process memory, to Microsoft. Exclude this
    /// executable from WER (a per-user setting) and suppress the WER dialog.
    /// </summary>
    private static bool KeepCrashDataLocal()
    {
        NativeMethods.SetErrorMode(NativeMethods.SEM_FAILCRITICALERRORS | NativeMethods.SEM_NOGPFAULTERRORBOX);
        string? exe = Environment.ProcessPath;
        return exe is not null && NativeMethods.WerAddExcludedApplication(exe, bAllUsers: false) >= 0;
    }

    /// <summary>Refuse to load DLLs from network shares or low-integrity locations; prefer System32 copies.</summary>
    private static bool BlockUntrustedImages()
    {
        uint flags = 0b111; // NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images
        return NativeMethods.SetProcessMitigationPolicy(NativeMethods.ProcessImageLoadPolicy, &flags, sizeof(uint));
    }

    /// <summary>Disable AppInit_DLLs, Winsock LSPs, global window-hook DLLs and legacy IMEs: classic code-injection routes.</summary>
    private static bool DisableExtensionPoints()
    {
        uint flags = 0b1; // DisableExtensionPoints
        return NativeMethods.SetProcessMitigationPolicy(NativeMethods.ProcessExtensionPointDisablePolicy, &flags, sizeof(uint));
    }

    /// <summary>
    /// Replace the process DACL so that other non-elevated processes running as the same user cannot read or write
    /// this process's memory, inject threads, or duplicate its handles (a common technique of info-stealers).
    /// An OWNER RIGHTS entry stops the owner from simply rewriting the DACL. Administrators with
    /// SeDebugPrivilege are not stopped by any DACL.
    /// </summary>
    private static bool RestrictProcessDacl()
    {
        SecurityIdentifier? user = WindowsIdentity.GetCurrent().User;
        if (user is null)
        {
            return false;
        }

        var dacl = new RawAcl(GenericAcl.AclRevision, 3);
        dacl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, RestrictedRights, user, false, null));
        dacl.InsertAce(1, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, RestrictedRights, new SecurityIdentifier("S-1-3-4"), false, null));
        dacl.InsertAce(2, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, AllAccess, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), false, null));

        var descriptor = new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent, null, null, null, dacl);
        byte[] binary = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(binary, 0);
        return NativeMethods.SetKernelObjectSecurity(
            NativeMethods.GetCurrentProcess(),
            NativeMethods.DACL_SECURITY_INFORMATION | NativeMethods.PROTECTED_DACL_SECURITY_INFORMATION,
            binary);
    }
}

internal static class WindowHardening
{
    /// <summary>
    /// Excludes the window from screenshots, screen recording, screen sharing and Windows Recall snapshots
    /// (it appears black or is omitted). Falls back to WDA_MONITOR on Windows versions before 10 2004.
    /// </summary>
    public static void Apply(Window window)
    {
        window.SourceInitialized += (_, _) =>
        {
            nint hwnd = new WindowInteropHelper(window).Handle;
            if (!NativeMethods.SetWindowDisplayAffinity(hwnd, NativeMethods.WDA_EXCLUDEFROMCAPTURE))
            {
                NativeMethods.SetWindowDisplayAffinity(hwnd, NativeMethods.WDA_MONITOR);
            }
        };
    }

    public static nint HandleOf(Window window) => new WindowInteropHelper(window).Handle;
}

/// <summary>Reads <see cref="PasswordBox"/> contents without ever creating a managed <see cref="string"/>.</summary>
internal static unsafe class PasswordInput
{
    /// <summary>
    /// PasswordBox keeps its text in a <see cref="SecureString"/> (encrypted in memory). It is copied to unmanaged
    /// UTF-16, transcoded into a guarded UTF-8 buffer, and the UTF-16 copy is zeroed and freed.
    /// </summary>
    public static SecureBuffer ReadUtf8(PasswordBox box)
    {
        using SecureString secure = box.SecurePassword;
        if (secure.Length == 0)
        {
            return new SecureBuffer(0);
        }

        nint unicode = Marshal.SecureStringToGlobalAllocUnicode(secure);
        try
        {
            var chars = new ReadOnlySpan<char>((void*)unicode, secure.Length);
            var buffer = new SecureBuffer(Encoding.UTF8.GetByteCount(chars));
            Encoding.UTF8.GetBytes(chars, buffer.Span);
            return buffer;
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(unicode);
        }
    }

    public static int Length(PasswordBox box)
    {
        using SecureString secure = box.SecurePassword;
        return secure.Length;
    }

    /// <summary>
    /// For multi-line text (notes), which WPF only exposes as a string. The string itself cannot be wiped;
    /// see docs/SECURITY.md.
    /// </summary>
    public static SecureBuffer Utf8(string text)
    {
        var buffer = new SecureBuffer(Encoding.UTF8.GetByteCount(text));
        Encoding.UTF8.GetBytes(text, buffer.Span);
        return buffer;
    }
}
