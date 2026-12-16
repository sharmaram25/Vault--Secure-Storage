using System.ComponentModel;
using System.Text;
using System.Windows.Threading;

namespace Vault.Desktop.Interop;

/// <summary>
/// Copies secrets with the raw Win32 clipboard API so no managed string is ever created, marks the data so
/// Windows Clipboard History, Cloud Clipboard (cross-device sync) and well-behaved clipboard managers ignore it,
/// and clears it after a timeout, but only if the clipboard still holds what we put there.
/// </summary>
internal static unsafe class SecureClipboard
{
    private static readonly DispatcherTimer ClearTimer = CreateTimer();
    private static uint s_ownedSequence;
    private static DateTime s_clearAtUtc;

    public static event EventHandler? StateChanged;

    /// <summary>Whether the clipboard currently holds a value copied by this app.</summary>
    public static bool HoldsCopiedValue => s_ownedSequence != 0 && NativeMethods.GetClipboardSequenceNumber() == s_ownedSequence;

    public static TimeSpan TimeUntilClear => HoldsCopiedValue && s_clearAtUtc > DateTime.UtcNow ? s_clearAtUtc - DateTime.UtcNow : TimeSpan.Zero;

    public static void CopyUtf8(nint owner, ReadOnlySpan<byte> utf8, TimeSpan clearAfter)
    {
        int chars = Encoding.UTF8.GetCharCount(utf8);
        nint handle = AllocateText(chars);
        char* text = Lock(handle);
        try
        {
            Encoding.UTF8.GetChars(utf8, new Span<char>(text, chars));
        }
        finally
        {
            NativeMethods.GlobalUnlock(handle);
        }

        Publish(owner, handle, chars, clearAfter);
    }

    public static void CopyText(nint owner, ReadOnlySpan<char> value, TimeSpan clearAfter)
    {
        nint handle = AllocateText(value.Length);
        char* text = Lock(handle);
        try
        {
            value.CopyTo(new Span<char>(text, value.Length));
        }
        finally
        {
            NativeMethods.GlobalUnlock(handle);
        }

        Publish(owner, handle, value.Length, clearAfter);
    }

    /// <summary>Empties the clipboard if it still holds the value we copied; leaves anything else alone.</summary>
    public static void ClearIfOwned(nint owner = 0)
    {
        ClearTimer.Stop();
        if (s_ownedSequence == 0)
        {
            return;
        }

        if (NativeMethods.GetClipboardSequenceNumber() == s_ownedSequence && TryOpen(owner))
        {
            NativeMethods.EmptyClipboard();
            NativeMethods.CloseClipboard();
        }

        s_ownedSequence = 0;
        StateChanged?.Invoke(null, EventArgs.Empty);
    }

    private static void Publish(nint owner, nint handle, int chars, TimeSpan clearAfter)
    {
        bool handedOver = false;
        try
        {
            if (!TryOpen(owner))
            {
                throw new Win32Exception("The clipboard is in use by another application. Try again.");
            }

            try
            {
                if (!NativeMethods.EmptyClipboard() || NativeMethods.SetClipboardData(NativeMethods.CF_UNICODETEXT, handle) == 0)
                {
                    throw new Win32Exception();
                }

                handedOver = true; // the system now owns the memory

                // Keep the value out of Win+V history, out of Cloud Clipboard sync, and away from clipboard monitors.
                SetMarker("ExcludeClipboardContentFromMonitorProcessing", 0);
                SetMarker("CanIncludeInClipboardHistory", 0);
                SetMarker("CanUploadToCloudClipboard", 0);
                SetMarker("Clipboard Viewer Ignore", 0);
            }
            finally
            {
                NativeMethods.CloseClipboard();
            }
        }
        finally
        {
            if (!handedOver)
            {
                WipeAndFree(handle, chars);
            }
        }

        s_ownedSequence = NativeMethods.GetClipboardSequenceNumber();
        s_clearAtUtc = DateTime.UtcNow + clearAfter;
        ClearTimer.Stop();
        ClearTimer.Interval = clearAfter;
        ClearTimer.Start();
        StateChanged?.Invoke(null, EventArgs.Empty);
    }

    private static nint AllocateText(int chars)
    {
        nint handle = NativeMethods.GlobalAlloc(NativeMethods.GMEM_MOVEABLE | NativeMethods.GMEM_ZEROINIT, (nuint)((chars + 1) * sizeof(char)));
        return handle != 0 ? handle : throw new Win32Exception();
    }

    private static char* Lock(nint handle)
    {
        var p = (char*)NativeMethods.GlobalLock(handle);
        if (p == null)
        {
            NativeMethods.GlobalFree(handle);
            throw new Win32Exception();
        }

        return p;
    }

    private static void WipeAndFree(nint handle, int chars)
    {
        var p = (char*)NativeMethods.GlobalLock(handle);
        if (p != null)
        {
            new Span<char>(p, chars + 1).Clear();
            NativeMethods.GlobalUnlock(handle);
        }

        NativeMethods.GlobalFree(handle);
    }

    private static void SetMarker(string format, uint value)
    {
        uint id = NativeMethods.RegisterClipboardFormat(format);
        if (id == 0)
        {
            return;
        }

        nint handle = NativeMethods.GlobalAlloc(NativeMethods.GMEM_MOVEABLE, sizeof(uint));
        if (handle == 0)
        {
            return;
        }

        var p = (uint*)NativeMethods.GlobalLock(handle);
        if (p != null)
        {
            *p = value;
            NativeMethods.GlobalUnlock(handle);
        }

        if (NativeMethods.SetClipboardData(id, handle) == 0)
        {
            NativeMethods.GlobalFree(handle);
        }
    }

    private static bool TryOpen(nint owner)
    {
        // Another process may hold the clipboard briefly; retry for ~200 ms.
        for (int attempt = 0; attempt < 10; attempt++)
        {
            if (NativeMethods.OpenClipboard(owner))
            {
                return true;
            }

            Thread.Sleep(20);
        }

        return false;
    }

    private static DispatcherTimer CreateTimer()
    {
        var timer = new DispatcherTimer(DispatcherPriority.Normal);
        timer.Tick += (_, _) => ClearIfOwned();
        return timer;
    }
}
