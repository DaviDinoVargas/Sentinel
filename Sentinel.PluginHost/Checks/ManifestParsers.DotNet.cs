using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Sentinel.PluginHost.Checks;

// NuGet. Três fontes:
// - projetos MSBuild (*.csproj, *.fsproj, *.vbproj, Directory.Build.props/targets): PackageReference e
//   GlobalPackageReference, com Version, VersionOverride ou elemento <Version>; $(Propriedade) é resolvida pelas
//   PropertyGroup do mesmo arquivo; sem versão fica "não resolvida" até a etapa de gestão central;
// - Directory.Packages.props (Central Package Management): PackageVersion e GlobalPackageReference;
// - packages.config (formato legado): package id/version.
// A resolução central (PackageReference sem versão → PackageVersion do Directory.Packages.props mais próximo
// acima do projeto) acontece em ResolveCentralVersions, porque cruza arquivos.
public static partial class ManifestParsers
{
    public static bool IsMsBuildProject(string fileName) =>
        fileName.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) || fileName.EndsWith(".fsproj", StringComparison.OrdinalIgnoreCase)
        || fileName.EndsWith(".vbproj", StringComparison.OrdinalIgnoreCase) || fileName is "Directory.Build.props" or "Directory.Build.targets";

    private static Result MsBuildProject(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        var document = LoadXml(content);
        var properties = MsBuildProperties(document);
        foreach (var item in document.Descendants().Where(e => e.Name.LocalName is "PackageReference" or "GlobalPackageReference"))
        {
            var package = item.Attribute("Include")?.Value ?? item.Attribute("Update")?.Value;
            var raw = item.Attribute("VersionOverride")?.Value ?? item.Attribute("Version")?.Value
                ?? item.Elements().FirstOrDefault(e => e.Name.LocalName is "VersionOverride" or "Version")?.Value;
            if (package is null || !ValidName("NuGet", package)) { issues.Add("PackageReference sem nome válido"); continue; }
            found.Add(new("NuGet", package, MsBuildVersion(raw, properties), item.Name.LocalName));
        }
        return new(found, issues);
    }

    private static Result CentralPackages(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        var document = LoadXml(content);
        var properties = MsBuildProperties(document);
        foreach (var item in document.Descendants().Where(e => e.Name.LocalName is "PackageVersion" or "GlobalPackageReference"))
        {
            var package = item.Attribute("Include")?.Value ?? item.Attribute("Update")?.Value;
            var raw = item.Attribute("Version")?.Value ?? item.Elements().FirstOrDefault(e => e.Name.LocalName == "Version")?.Value;
            if (package is null || !ValidName("NuGet", package)) { issues.Add("PackageVersion sem nome válido"); continue; }
            var version = MsBuildVersion(raw, properties);
            if (version == Unresolved) issues.Add("PackageVersion sem versão resolvida");
            found.Add(new("NuGet", package, version, item.Name.LocalName));
        }
        return new(found, issues);
    }

    private static Result PackagesConfig(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        foreach (var item in LoadXml(content).Descendants().Where(e => e.Name.LocalName == "package"))
        {
            var id = item.Attribute("id")?.Value; var version = item.Attribute("version")?.Value;
            if (id is null || version is null || !ValidName("NuGet", id)) { issues.Add("package inválido"); continue; }
            found.Add(new("NuGet", id, SafeVersion(version), "packages.config"));
        }
        return new(found, issues);
    }

    private static Dictionary<string, string> MsBuildProperties(XDocument document)
    {
        var properties = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var group in document.Descendants().Where(e => e.Name.LocalName == "PropertyGroup"))
            foreach (var property in group.Elements())
                if (property.Attribute("Condition") is null) properties[property.Name.LocalName] = property.Value.Trim();
        return properties;
    }

    private static string MsBuildVersion(string? raw, IReadOnlyDictionary<string, string> properties)
    {
        if (string.IsNullOrWhiteSpace(raw)) return Unresolved;
        var value = raw;
        for (var depth = 0; depth < 8 && value.Contains("$(", StringComparison.Ordinal); depth++)
        {
            var unresolved = false;
            value = MsBuildProperty().Replace(value, match =>
            {
                if (properties.TryGetValue(match.Groups["name"].Value, out var replacement)) return replacement;
                unresolved = true;
                return match.Value;
            });
            if (unresolved) return Unresolved;
        }
        return value.Contains("$(", StringComparison.Ordinal) ? Unresolved : SafeVersion(value);
    }

    // PackageReference sem versão em um projeto recebe a PackageVersion do Directory.Packages.props mais próximo
    // acima dele (mesma regra de busca do NuGet). Nome comparado sem diferenciar maiúsculas, como no NuGet.
    // Devolve as declarações com a versão central aplicada e os projetos cuja referência continua sem versão.
    public static (IReadOnlyList<(Declared Item, string File)> Items, IReadOnlySet<string> StillUnresolved) ResolveCentralVersions(IReadOnlyList<(Declared Item, string File)> items)
    {
        var central = items.Where(entry => Path.GetFileName(entry.File) == "Directory.Packages.props" && entry.Item.Kind == "PackageVersion" && entry.Item.Version != Unresolved)
            .GroupBy(entry => Directory(entry.File), StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.GroupBy(entry => entry.Item.Name, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(byName => byName.Key, byName => byName.First().Item.Version, StringComparer.OrdinalIgnoreCase), StringComparer.Ordinal);
        var unresolved = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<(Declared, string)>(items.Count);
        foreach (var (item, file) in items)
        {
            if (item.Ecosystem != "NuGet" || item.Kind != "PackageReference" || item.Version != Unresolved || Path.GetFileName(file) == "Directory.Packages.props")
            { result.Add((item, file)); continue; }
            string? version = null;
            for (var directory = Directory(file); version is null; directory = Directory(directory))
            {
                if (central.TryGetValue(directory, out var versions))
                {
                    version = versions.GetValueOrDefault(item.Name);
                    break; // o NuGet usa só o arquivo central mais próximo
                }
                if (directory.Length == 0) break;
            }
            if (version is null) unresolved.Add(file);
            result.Add((version is null ? item : item with { Version = version }, file));
        }
        return (result, unresolved);

        static string Directory(string path)
        {
            var slash = path.LastIndexOf('/');
            return slash < 0 ? "" : path[..slash];
        }
    }

    [GeneratedRegex(@"\$\((?<name>[A-Za-z_][A-Za-z0-9_.-]*)\)")] private static partial Regex MsBuildProperty();
}
