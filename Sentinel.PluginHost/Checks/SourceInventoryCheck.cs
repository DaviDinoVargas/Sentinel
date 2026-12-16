using System.Text.Json;
using System.Xml;
using Sentinel.Contracts;

namespace Sentinel.PluginHost.Checks;

public sealed class SourceInventoryCheck : IIsolatedCheck
{
    public async Task<PluginExecutionResult> RunAsync(PluginExecutionRequest request, CancellationToken ct)
    {
        if (request.SourceRoot != "/source" || !Directory.Exists(request.SourceRoot)) return PluginExecutionResult.Failed(request.ContractVersion, "Snapshot somente leitura indisponível.");
        var files = Directory.EnumerateFiles(request.SourceRoot, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal).ToArray();
        if (files.Length > SourceArchivePolicy.MaximumFiles) throw new InvalidDataException("Inventário excedeu orçamento.");
        var extensions = files.GroupBy(f => Path.GetExtension(f).ToLowerInvariant()).Select(g => new { extension = string.IsNullOrEmpty(g.Key) ? "(sem extensão)" : g.Key, count = g.Count() }).OrderByDescending(g => g.count).Take(30).ToArray();
        var dependencies = new List<object>(); var unparsed = new List<string>(); var parsed = 0; var dependencyCount = 0;
        var unparsedKeys = new HashSet<string>(StringComparer.Ordinal);
        void MarkUnparsed(string file) { if (unparsedKeys.Add(file)) unparsed.Add(file); }
        string Relative(string file) => Path.GetRelativePath(request.SourceRoot, file).Replace('\\', '/');
        var perEcosystem = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var rootFull = Path.GetFullPath(request.SourceRoot).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var queue = new Queue<(string File, Func<string, ManifestParsers.Result> Adapter)>();
        var queued = new HashSet<string>(StringComparer.Ordinal);
        var collected = new List<(ManifestParsers.Declared Item, string File)>();
        foreach (var file in files)
        {
            var relative = Relative(file);
            var adapter = ManifestParsers.AdapterFor(relative);
            if (adapter is not null) { queue.Enqueue((file, adapter)); queued.Add(Path.GetFullPath(file)); }
            else if (ManifestParsers.KnownWithoutAdapter(Path.GetFileName(file))) MarkUnparsed(relative);
        }
        while (queue.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var (file, adapter) = queue.Dequeue(); var relative = Relative(file);
            ManifestParsers.Result result;
            try { result = adapter(await File.ReadAllTextAsync(file, ct)); }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException or XmlException or FormatException or ArgumentException) { MarkUnparsed(relative); continue; }
            if (result.Issues.Count > 0) MarkUnparsed(relative);
            // "-r outro.txt": o arquivo incluído é lido pelo mesmo adaptador mesmo que o nome não seja reconhecido.
            // Inclusão que sai do snapshot ou aponta para arquivo ausente deixa o manifesto incompleto.
            foreach (var include in result.Includes ?? [])
            {
                var target = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(file)!, include));
                if (!target.StartsWith(rootFull, StringComparison.Ordinal) || !File.Exists(target)) { MarkUnparsed(relative); continue; }
                if (queued.Add(target)) queue.Enqueue((target, ManifestParsers.Requirements));
            }
            parsed++;
            foreach (var item in result.Dependencies) collected.Add((item, relative));
        }
        // NuGet Central Package Management: PackageReference sem versão recebe a do Directory.Packages.props.
        var (resolvedItems, unresolvedCentral) = ManifestParsers.ResolveCentralVersions(collected);
        foreach (var (item, relative) in resolvedItems)
        {
            dependencyCount++;
            perEcosystem[item.Ecosystem] = perEcosystem.GetValueOrDefault(item.Ecosystem) + 1;
            if (dependencies.Count < 100) dependencies.Add(new { ecosystem = item.Ecosystem, name = item.Name, declaredVersion = item.Version, kind = item.Kind, file = relative });
        }
        var unparsedCount = unparsed.Count;
        string Describe() => JsonSerializer.Serialize(new { kind = "source-inventory-v1", sourceSha256 = request.SourceSha256, fileCount = files.Length, extensions = extensions.Take(16), parsedManifests = parsed, ecosystems = perEcosystem, projectsWithoutCentralVersion = unresolvedCentral.Count,
            dependencies, dependencyCount, exportedDependencies = dependencies.Count, dependencyLimit = 100, unparsedManifests = unparsed.Take(30), unparsedCount,
            truncated = dependencies.Count < dependencyCount || unparsedCount > Math.Min(unparsed.Count, 30) || extensions.Length > 16,
            limitations = new[] { "Classificação por extensão e leitura estruturada de manifestos (npm, NuGet com gestão central, PyPI, Go, crates.io, Maven/Gradle, Packagist, RubyGems); sem build, restore, resolução, rede ou execução do alvo. Gradle e Gemfile são programas: instrução não reconhecida marca o manifesto como não lido.", "Dependências declaradas, não resolvidas; transitivas/CVEs/licenças/uso real não avaliados. Máximo 100 declarações exportadas.", "Arquivos .gitleaksignore não materializados por política; o ZIP original e seu hash permanecem imutáveis." } });
        var details = Describe();
        while (details.Length > 14000 && dependencies.Count > 0) { dependencies.RemoveAt(dependencies.Count - 1); details = Describe(); }
        while (details.Length > 14000 && unparsed.Count > 0) { unparsed.RemoveAt(unparsed.Count - 1); details = Describe(); }
        return new(request.ContractVersion, PluginExecutionOutcome.Succeeded,
            [new("SRC-INV-01", "Informational", $"Inventário: {files.Length} arquivos, {parsed} manifestos lidos, {unparsedCount} manifestos sem adaptador/parse válido. {dependencies.Count}/{dependencyCount} declarações exportadas; dependências não avaliadas quanto a vulnerabilidades.", "Confirmed-by-inspection", "Info")],
            [new("Inventário do snapshot e dependências declaradas (recorte limitado).", details)], []);
    }
}
