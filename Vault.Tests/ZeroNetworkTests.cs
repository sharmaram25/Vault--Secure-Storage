using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;

namespace Vault.Tests;

/// <summary>
/// Enforces "zero network" at build time by inspecting the compiled assemblies' metadata: they may not reference
/// any System.Net / System.Web type or assembly, and may only P/Invoke into an allow-list of native libraries.
/// A change that adds networking code fails this test.
/// </summary>
public class ZeroNetworkTests
{
    private static readonly string[] ForbiddenPrefixes = ["System.Net", "System.Web", "Microsoft.AspNetCore", "System.ServiceModel"];

    private static readonly HashSet<string> AllowedNativeLibraries = new(StringComparer.OrdinalIgnoreCase)
    {
        "libsodium", "user32.dll", "kernel32.dll", "wer.dll", "advapi32.dll",
    };

    public static TheoryData<string> ShippedAssemblies => new() { "Vault.Core.dll", "Vault.dll" };

    [Theory]
    [MemberData(nameof(ShippedAssemblies))]
    public void Assembly_references_no_networking_code(string fileName)
    {
        string path = Path.Combine(AppContext.BaseDirectory, fileName);
        Assert.True(File.Exists(path), $"{path} not found");
        using var pe = new PEReader(File.OpenRead(path));
        MetadataReader metadata = pe.GetMetadataReader();

        List<string> assemblyRefs = metadata.AssemblyReferences
            .Select(h => metadata.GetString(metadata.GetAssemblyReference(h).Name)).ToList();
        Assert.DoesNotContain(assemblyRefs, IsForbidden);

        List<string> typeNamespaces = metadata.TypeReferences
            .Select(h => metadata.GetString(metadata.GetTypeReference(h).Namespace)).Distinct().ToList();
        Assert.DoesNotContain(typeNamespaces, IsForbidden);

        List<string> nativeLibraries = Enumerable.Range(1, metadata.GetTableRowCount(TableIndex.ModuleRef))
            .Select(row => metadata.GetString(metadata.GetModuleReference(MetadataTokens.ModuleReferenceHandle(row)).Name)).ToList();
        Assert.NotEmpty(nativeLibraries);
        Assert.All(nativeLibraries, lib => Assert.Contains(lib, AllowedNativeLibraries));
        Assert.NotEmpty(typeNamespaces); // sanity: we really read the metadata
    }

    private static bool IsForbidden(string name) => ForbiddenPrefixes.Any(p => name.StartsWith(p, StringComparison.Ordinal));
}
