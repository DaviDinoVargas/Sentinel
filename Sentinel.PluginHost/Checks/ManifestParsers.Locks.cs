using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace Sentinel.PluginHost.Checks;

// Arquivos de lock: versões RESOLVIDAS, inclusive transitivas, sem executar o gerenciador. Seção "lock" (ou
// "lock-dev" quando o lock distingue dependências de desenvolvimento). Um pacote aparece uma vez por lock e seção;
// se o lock resolve mais de uma versão dele, as versões vão juntas, ordenadas ("1.0.0 | 2.1.0"), para que o SUP-06
// compare um item por pacote em vez de recusar o inventário por chave repetida. Entradas do próprio projeto
// (raiz, workspace, link, caminho local) não são dependências de terceiros e ficam de fora.
//
// go.sum NÃO é lido: lista hashes de versões consultadas durante a resolução, não o conjunto efetivamente usado.
public static partial class ManifestParsers
{
    public static bool IsLockKind(string kind) => kind is "lock" or "lock-dev";

    private static Result Aggregate(string ecosystem, IEnumerable<(string Name, string Version, bool Dev)> entries, List<string> issues)
    {
        var found = new List<Declared>();
        foreach (var group in entries.GroupBy(entry => (entry.Name, entry.Dev)))
        {
            if (!ValidName(ecosystem, group.Key.Name)) { issues.Add("pacote do lock com nome inválido"); continue; }
            var versions = group.Select(entry => entry.Version.Trim()).Where(version => version.Length > 0).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
            if (versions.Length == 0) { issues.Add("pacote do lock sem versão"); continue; }
            found.Add(new(ecosystem, group.Key.Name, SafeVersion(string.Join(" | ", versions)), group.Key.Dev ? "lock-dev" : "lock"));
        }
        // O mesmo pacote como dev e não-dev: fica só como não-dev (é o que vai para produção).
        var production = found.Where(item => item.Kind == "lock").Select(item => item.Name).ToHashSet(StringComparer.Ordinal);
        return new(found.Where(item => item.Kind == "lock" || !production.Contains(item.Name)).ToList(), issues);
    }

    // package-lock.json / npm-shrinkwrap.json: lockfileVersion 2/3 ("packages") ou 1 ("dependencies" aninhadas).
    private static Result NpmLock(string content)
    {
        var issues = new List<string>(); var entries = new List<(string, string, bool)>();
        var root = JsonNode.Parse(content, documentOptions: new JsonDocumentOptions { MaxDepth = 256 }) as JsonObject ?? throw new JsonException("Lock inválido.");
        if (root["packages"] is JsonObject packages)
        {
            foreach (var (path, value) in packages)
            {
                if (path.Length == 0 || value is not JsonObject package) continue; // raiz do projeto
                var marker = path.LastIndexOf("node_modules/", StringComparison.Ordinal);
                if (marker < 0) continue; // pacote de workspace (caminho local)
                if (package["link"] is JsonValue link && link.GetValueKind() == JsonValueKind.True) continue;
                var name = StringOf(package["name"]) ?? path[(marker + "node_modules/".Length)..];
                var version = StringOf(package["version"]);
                if (version is null) { issues.Add("pacote do lock sem versão"); continue; }
                entries.Add((name, version, package["dev"] is JsonValue dev && dev.GetValueKind() == JsonValueKind.True));
            }
        }
        else if (root["dependencies"] is JsonObject legacy) NpmLockV1(legacy, entries, issues, 0);
        else issues.Add("lock sem pacotes reconhecíveis");
        return Aggregate("npm", entries, issues);
    }

    private static void NpmLockV1(JsonObject dependencies, List<(string, string, bool)> entries, List<string> issues, int depth)
    {
        if (depth > 64) { issues.Add("lock aninhado demais"); return; }
        foreach (var (name, value) in dependencies)
        {
            if (value is not JsonObject package) { issues.Add("pacote do lock inválido"); continue; }
            var version = StringOf(package["version"]);
            if (version is null || version.StartsWith("file:", StringComparison.Ordinal) || version.StartsWith("link:", StringComparison.Ordinal)) continue;
            entries.Add((name, version, package["dev"] is JsonValue dev && dev.GetValueKind() == JsonValueKind.True));
            if (package["dependencies"] is JsonObject nested) NpmLockV1(nested, entries, issues, depth + 1);
        }
    }

    // yarn.lock clássico (v1) e Berry (v2+): cabeçalho sem indentação com os especificadores, "version" indentado.
    private static Result YarnLock(string content)
    {
        var issues = new List<string>(); var entries = new List<(string, string, bool)>();
        string[]? names = null;
        foreach (var line in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (!char.IsWhiteSpace(line[0]))
            {
                names = line.TrimEnd().EndsWith(':') && !line.StartsWith("__metadata", StringComparison.Ordinal) ? YarnNames(line.TrimEnd()[..^1]) : null;
                continue;
            }
            if (names is null) continue;
            var version = YarnVersion().Match(line);
            if (!version.Success) continue;
            foreach (var name in names) entries.Add((name, version.Groups["version"].Value, false));
            names = null;
        }
        return Aggregate("npm", entries, issues);
    }

    // '"@scope/a@^1.0.0", "@scope/a@npm:^1.1"' → ["@scope/a"]; especificadores de workspace/link/arquivo são locais.
    private static string[] YarnNames(string header)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in header.Split(','))
        {
            var specifier = raw.Trim().Trim('"');
            var at = specifier.IndexOf('@', 1);
            if (at <= 0) continue;
            var range = specifier[(at + 1)..];
            if (range.StartsWith("workspace:", StringComparison.Ordinal) || range.StartsWith("link:", StringComparison.Ordinal) || range.StartsWith("file:", StringComparison.Ordinal)
                || range.StartsWith("portal:", StringComparison.Ordinal) || range.StartsWith("patch:", StringComparison.Ordinal)) continue;
            names.Add(specifier[..at]);
        }
        return names.ToArray();
    }

    // pnpm-lock.yaml: chaves de "packages" — v5 "/nome/1.0.0", v6 "/nome@1.0.0", v9 "nome@1.0.0(peer@2)".
    private static Result PnpmLock(string content)
    {
        var issues = new List<string>(); var entries = new List<(string, string, bool)>();
        YamlMappingNode root;
        try
        {
            var yaml = new YamlStream();
            yaml.Load(new StringReader(content));
            root = yaml.Documents.Count == 1 && yaml.Documents[0].RootNode is YamlMappingNode mapping ? mapping : throw new FormatException("pnpm-lock com formato inesperado.");
        }
        catch (YamlException error) { throw new FormatException("pnpm-lock inválido.", error); }
        if (!root.Children.TryGetValue(new YamlScalarNode("packages"), out var packagesNode)) return new([], issues);
        if (packagesNode is not YamlMappingNode packages) throw new FormatException("packages inválido.");
        foreach (var (keyNode, valueNode) in packages.Children)
        {
            var key = (keyNode as YamlScalarNode)?.Value ?? "";
            var parsed = PnpmKey().Match(key);
            if (!parsed.Success) { issues.Add("chave do pnpm-lock não reconhecida"); continue; }
            var dev = valueNode is YamlMappingNode details && details.Children.TryGetValue(new YamlScalarNode("dev"), out var devNode) && (devNode as YamlScalarNode)?.Value == "true";
            entries.Add((parsed.Groups["name"].Value, parsed.Groups["version"].Value, dev));
        }
        return Aggregate("npm", entries, issues);
    }

    // Pipfile.lock: "default" e "develop"; versão "==x".
    private static Result PipfileLock(string content)
    {
        var issues = new List<string>(); var entries = new List<(string, string, bool)>();
        var root = JsonNode.Parse(content, documentOptions: new JsonDocumentOptions { MaxDepth = 32 }) as JsonObject ?? throw new JsonException("Lock inválido.");
        foreach (var (section, dev) in new[] { ("default", false), ("develop", true) })
        {
            if (root[section] is not JsonObject packages) continue;
            foreach (var (name, value) in packages)
            {
                if (value is not JsonObject package) { issues.Add("pacote do lock inválido"); continue; }
                if (StringOf(package["version"]) is { } version) entries.Add((NormalizePyPi(name), version.TrimStart('='), dev));
                else if (package.ContainsKey("path") || package.ContainsKey("editable")) continue; // projeto local
                else if (package.ContainsKey("git")) entries.Add((NormalizePyPi(name), "vcs", dev));
                else issues.Add("pacote do lock sem versão");
            }
        }
        return Aggregate("PyPI", entries, issues);
    }

    // poetry.lock, Cargo.lock e uv.lock: tabelas-array [[package]] com name/version. Pacote sem origem de registro
    // (membro do workspace, caminho local) é do próprio projeto.
    private static Result TomlPackageLock(string content, string ecosystem)
    {
        var issues = new List<string>(); var entries = new List<(string, string, bool)>();
        var toml = TomlSubset.Parse(content);
        if (toml["package"] is not JsonArray packages) return new([], issues);
        foreach (var item in packages)
        {
            if (item is not JsonObject package || StringOf(package["name"]) is not { } name || StringOf(package["version"]) is not { } version) { issues.Add("pacote do lock inválido"); continue; }
            var local = ecosystem switch
            {
                "crates.io" => package["source"] is null,
                _ => package["source"] is JsonObject source && (source.ContainsKey("directory") || source.ContainsKey("editable") || source.ContainsKey("virtual")
                    || StringOf(source["type"]) is "directory" or "file"),
            };
            if (local) continue;
            var dev = StringOf(package["category"]) == "dev";
            entries.Add((ecosystem == "PyPI" ? NormalizePyPi(name) : name, version, dev));
        }
        return Aggregate(ecosystem, entries, issues);
    }

    // composer.lock: "packages" e "packages-dev".
    private static Result ComposerLock(string content)
    {
        var issues = new List<string>(); var entries = new List<(string, string, bool)>();
        var root = JsonNode.Parse(content, documentOptions: new JsonDocumentOptions { MaxDepth = 64 }) as JsonObject ?? throw new JsonException("Lock inválido.");
        foreach (var (section, dev) in new[] { ("packages", false), ("packages-dev", true) })
        {
            if (root[section] is null) continue;
            if (root[section] is not JsonArray packages) { issues.Add($"{section} não é lista"); continue; }
            foreach (var item in packages)
                if (item is JsonObject package && StringOf(package["name"]) is { } name && StringOf(package["version"]) is { } version) entries.Add((name.ToLowerInvariant(), version, dev));
                else issues.Add("pacote do lock inválido");
        }
        return Aggregate("Packagist", entries, issues);
    }

    // packages.lock.json (NuGet): por framework de destino; "Project" é referência entre projetos da solução.
    private static Result NuGetLock(string content)
    {
        var issues = new List<string>(); var entries = new List<(string, string, bool)>();
        var root = JsonNode.Parse(content, documentOptions: new JsonDocumentOptions { MaxDepth = 32 }) as JsonObject ?? throw new JsonException("Lock inválido.");
        if (root["dependencies"] is not JsonObject frameworks) return new([], ["lock sem dependências"]);
        foreach (var (_, value) in frameworks)
        {
            if (value is not JsonObject packages) { issues.Add("framework do lock inválido"); continue; }
            foreach (var (name, details) in packages)
            {
                if (details is not JsonObject package) { issues.Add("pacote do lock inválido"); continue; }
                if (StringOf(package["type"]) == "Project") continue;
                if (StringOf(package["resolved"]) is { } version) entries.Add((name, version, false));
                else issues.Add("pacote do lock sem versão");
            }
        }
        // NuGet não diferencia maiúsculas: agrupa pelo nome como aparece primeiro.
        var canonical = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        return Aggregate("NuGet", entries.Select(entry => (canonical.TryAdd(entry.Item1, entry.Item1) ? entry.Item1 : canonical[entry.Item1], entry.Item2, entry.Item3)), issues);
    }

    // Gemfile.lock: seções GEM, GIT e PATH, linhas "    nome (versão)" sob "  specs:" (6 espaços são dependências
    // das gems, já listadas como specs próprias). PATH é o próprio projeto (gemspec local) e fica de fora.
    private static Result GemfileLock(string content)
    {
        var issues = new List<string>(); var entries = new List<(string, string, bool)>();
        string? section = null; var inSpecs = false;
        foreach (var line in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (line.Length == 0) { inSpecs = false; continue; }
            if (!char.IsWhiteSpace(line[0])) { section = line.Trim(); inSpecs = false; continue; }
            if (line == "  specs:") { inSpecs = true; continue; }
            if (!inSpecs || section is not ("GEM" or "GIT")) continue;
            var spec = GemLockSpec().Match(line);
            if (spec.Success) entries.Add((spec.Groups["name"].Value, section == "GIT" ? "vcs" : spec.Groups["version"].Value, false));
        }
        return Aggregate("RubyGems", entries, issues);
    }

    [GeneratedRegex(@"\A\s+version:?\s+""?(?<version>[^""\s]+)""?\s*\z")] private static partial Regex YarnVersion();
    [GeneratedRegex(@"\A/?(?<name>(?:@[^/@]+/)?[^/@(]+)[@/](?<version>[0-9][^/(_\s]*)(?:[(_].*)?\z")] private static partial Regex PnpmKey();
    [GeneratedRegex(@"\A {4}(?<name>[A-Za-z0-9][A-Za-z0-9_.-]*) \((?<version>[^)]+)\)\z")] private static partial Regex GemLockSpec();
}
