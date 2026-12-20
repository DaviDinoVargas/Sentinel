using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using Sentinel.Contracts;

namespace Sentinel.PluginHost.Checks;

// Adaptadores de manifestos de dependências DECLARADAS (SRC-INV-01; comparados pelo SUP-06). Cada adaptador
// lê um arquivo do snapshot como texto, sem build, restore, rede ou execução, e devolve as declarações
// encontradas mais a lista de problemas: qualquer problema marca o manifesto como lido de forma incompleta
// (o inventário o lista em unparsedManifests e o diff de SBOM recusa afirmar comparação completa).
//
// Regras comuns:
// - nome validado por ecossistema (nunca URL, caminho ou credencial);
// - versão exportada é a declaração textual saneada; referências que não são versão viram um marcador
//   fixo: "*" (sem restrição), "vcs" (git/hg/svn), "local" (caminho), "url" (arquivo remoto),
//   "workspace" (herdada do workspace), "managed" (definida por BOM/parent/gestão central declarada);
//   versão por variável que não se resolve no próprio snapshot fica "não resolvida";
// - URLs, caminhos, índices de pacotes e hashes nunca são exportados.
public static partial class ManifestParsers
{
    public sealed record Declared(string Ecosystem, string Name, string Version, string Kind);
    // Includes: outros manifestos que este declara incorporar (por exemplo "-r base.txt"), em caminho relativo ao
    // próprio arquivo; o inventário os lê mesmo quando o nome não seria reconhecido sozinho.
    public sealed record Result(IReadOnlyList<Declared> Dependencies, IReadOnlyList<string> Issues, IReadOnlyList<string>? Includes = null);

    public const string Unresolved = "não resolvida";
    // Identifica o conjunto de adaptadores que produziu um inventário. O SUP-06 só compara inventários do mesmo
    // conjunto: com leitores diferentes, uma "adição" pode ser apenas um manifesto que antes não era lido.
    // Mudou um adaptador de forma que altere o que é exportado → mudar este valor.
    public const string AdapterSet = "manifests-2026.12";
    public const string NotExported = "referência não exportada";
    public static readonly string[] Ecosystems = ["npm", "NuGet", "PyPI", "Go", "crates.io", "Maven", "Packagist", "RubyGems"];

    // Nome do arquivo → adaptador, ou null se o arquivo não é manifesto conhecido.
    public static Func<string, Result>? AdapterFor(string relativePath)
    {
        var name = Path.GetFileName(relativePath);
        if (name == "package.json") return Npm;
        if (name is "package-lock.json" or "npm-shrinkwrap.json") return NpmLock;
        if (name == "yarn.lock") return YarnLock;
        if (name == "pnpm-lock.yaml") return PnpmLock;
        if (name == "Pipfile.lock") return PipfileLock;
        if (name is "poetry.lock" or "uv.lock") return content => TomlPackageLock(content, "PyPI");
        if (name == "Cargo.lock") return content => TomlPackageLock(content, "crates.io");
        if (name == "composer.lock") return ComposerLock;
        if (name == "packages.lock.json") return NuGetLock;
        if (name is "Gemfile.lock" or "gems.locked") return GemfileLock;
        if (IsMsBuildProject(name)) return MsBuildProject;
        if (name == "Directory.Packages.props") return CentralPackages;
        if (name == "packages.config") return PackagesConfig;
        if (name == "composer.json") return Composer;
        if (name is "Gemfile" or "gems.rb") return Gemfile;
        if (name.EndsWith(".gemspec", StringComparison.Ordinal)) return Gemspec;
        if (name == "pyproject.toml") return PyProject;
        if (name == "Pipfile") return Pipfile;
        if (name == "go.mod") return GoMod;
        if (name == "Cargo.toml") return CargoManifest;
        if (name == "pom.xml") return MavenPom;
        if (name is "build.gradle" or "build.gradle.kts") return GradleBuild;
        if (name.EndsWith(".versions.toml", StringComparison.Ordinal)) return VersionCatalog;
        if (IsRequirementsFile(relativePath)) return Requirements;
        return null;
    }

    // Manifestos reconhecidos pelo nome para os quais ainda não há adaptador: aparecem como não lidos.
    public static bool KnownWithoutAdapter(string fileName) =>
        fileName is "Package.swift" or "pubspec.yaml" or "mix.exs" or "project.clj" or "deps.edn" or "build.sbt" or "stack.yaml" or "cabal.project" or "conanfile.txt" or "vcpkg.json" or "environment.yml";

    public static bool IsRequirementsFile(string relativePath)
    {
        var name = Path.GetFileName(relativePath);
        if (!name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) && !name.EndsWith(".in", StringComparison.OrdinalIgnoreCase)) return false;
        if (RequirementsName().IsMatch(name)) return true;
        var directory = Path.GetFileName(Path.GetDirectoryName(relativePath.Replace('\\', '/')) ?? "");
        return directory.Equals("requirements", StringComparison.OrdinalIgnoreCase) && !name.Contains("constraint", StringComparison.OrdinalIgnoreCase);
    }

    // Versão textual saneada: só caracteres de especificadores de versão dos ecossistemas suportados.
    public static string SafeVersion(string value)
    {
        var trimmed = value.Trim();
        return SafeVersionPattern().IsMatch(trimmed) ? trimmed : NotExported;
    }

    public static bool ValidName(string ecosystem, string name) => ecosystem switch
    {
        "npm" => NpmName().IsMatch(name),
        "NuGet" => NuGetName().IsMatch(name),
        "PyPI" => PyPiName().IsMatch(name),
        "Go" => name.Length <= 300 && GoModulePath().IsMatch(name) && !name.Contains("..", StringComparison.Ordinal),
        "crates.io" => CrateName().IsMatch(name),
        "Maven" => MavenName().IsMatch(name),
        "Packagist" => name.Length <= 200 && PackagistName().IsMatch(name),
        "RubyGems" => GemName().IsMatch(name),
        _ => false,
    };

    // Seções (kind) aceitas por ecossistema; o diff de SBOM usa a mesma regra.
    public static bool ValidKind(string ecosystem, string kind) => IsLockKind(kind) ? Ecosystems.Contains(ecosystem) : ecosystem switch
    {
        "npm" => kind is "dependencies" or "devDependencies" or "peerDependencies" or "optionalDependencies",
        "NuGet" => kind is "PackageReference" or "GlobalPackageReference" or "PackageVersion" or "packages.config",
        "PyPI" => kind is "requirements" or "project" or "poetry" or "packages" or "dev-packages" || GroupKind().IsMatch(kind) && kind.Split(':')[0] is "optional" or "group" or "poetry-group" or "pdm-dev",
        "Go" => kind is "require" or "require-indirect" or "replace",
        "crates.io" => kind is "dependencies" or "dev-dependencies" or "build-dependencies" or "workspace"
            || GroupKind().IsMatch(kind) && kind.Split(':')[0] is "target-dependencies" or "target-dev-dependencies" or "target-build-dependencies",
        "Maven" => ValidMavenKind(kind),
        "Packagist" => kind is "require" or "require-dev",
        "RubyGems" => kind is "default" or "gemspec-runtime" or "gemspec-development" || GroupKind().IsMatch(kind) && kind.StartsWith("group:", StringComparison.Ordinal),
        _ => false,
    };

    // PEP 503: minúsculas e sequências de - _ . viram um hífen.
    public static string NormalizePyPi(string name) => PyPiSeparators().Replace(name.ToLowerInvariant(), "-");

    // ---------------- npm ----------------

    private static Result Npm(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        using var json = JsonDocument.Parse(content, new JsonDocumentOptions { MaxDepth = 32 });
        if (json.RootElement.ValueKind != JsonValueKind.Object || json.RootElement.EnumerateObject().GroupBy(property => property.Name).Any(group => group.Count() != 1))
            throw new JsonException("Manifesto ambíguo ou inválido.");
        foreach (var kind in new[] { "dependencies", "devDependencies", "peerDependencies", "optionalDependencies" })
        {
            if (!json.RootElement.TryGetProperty(kind, out var packages)) continue;
            if (packages.ValueKind != JsonValueKind.Object) { issues.Add($"{kind} não é objeto"); continue; }
            if (packages.EnumerateObject().GroupBy(property => property.Name).Any(group => group.Count() != 1)) issues.Add($"{kind} com pacote repetido");
            foreach (var package in packages.EnumerateObject())
            {
                if (!ValidName("npm", package.Name) || package.Value.ValueKind != JsonValueKind.String) { issues.Add($"{kind}: entrada inválida"); continue; }
                found.Add(new("npm", package.Name, SafeVersion(package.Value.GetString()!), kind));
            }
        }
        return new(found, issues);
    }

    internal static XDocument LoadXml(string content)
    {
        using var reader = XmlReader.Create(new StringReader(content), new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = SourceArchivePolicy.MaximumFileBytes,
        });
        return XDocument.Load(reader);
    }

    // ---------------- PyPI ----------------

    // requirements*.txt / *.in (pip): comentários, continuação com "\", opções por requisito (--hash) e de
    // arquivo (-r, -c, --index-url...) ignoradas sem exportar; -e/URL/VCS só com nome declarado (#egg= ou
    // "nome @ url"); caminho local sem nome não é exportável e conta como problema.
    public static Result Requirements(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>(); var includes = new List<string>();
        foreach (var raw in LogicalLines(content))
        {
            var line = StripComment(raw).Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith('-'))
            {
                var include = IncludePrefix().Match(line);
                if (include.Success)
                {
                    var included = include.Groups["target"].Value.Trim();
                    if (IsUrl(included) || included.Contains("${", StringComparison.Ordinal)) issues.Add("inclusão remota ou por variável não lida");
                    else includes.Add(included);
                    continue;
                }
                var editable = EditablePrefix().Match(line);
                if (!editable.Success) continue; // -c/--index-url/--hash/...: não são dependências
                var target = editable.Groups["target"].Value.Trim();
                if (EggName(target) is { } egg) found.Add(new("PyPI", egg, IsVcs(target) ? "vcs" : IsUrl(target) ? "url" : "local", "requirements"));
                // "-e ." / "-e ./pacote": projeto local do próprio repositório, cujas dependências vêm do manifesto dele.
                else if (!IsVcs(target) && !IsUrl(target)) continue;
                else issues.Add("requisito editável remoto sem nome declarado");
                continue;
            }
            line = PerRequirementOption().Replace(line, "").Trim();
            if (Pep508(line, "requirements") is { } declared) found.Add(declared);
            else if (EggName(line) is { } egg) found.Add(new("PyPI", egg, IsVcs(line) ? "vcs" : IsUrl(line) ? "url" : "local", "requirements"));
            else issues.Add("linha de requisito não reconhecida");
        }
        return new(found, issues, includes);
    }

    // PEP 508: nome[extras] especificadores ; marcadores   |   nome[extras] @ url ; marcadores
    internal static Declared? Pep508(string requirement, string kind)
    {
        var match = Pep508Pattern().Match(requirement.Trim());
        if (!match.Success) return null;
        var name = match.Groups["name"].Value;
        if (!ValidName("PyPI", name)) return null;
        var normalized = NormalizePyPi(name);
        if (match.Groups["url"].Success)
        {
            var url = match.Groups["url"].Value;
            return new("PyPI", normalized, IsVcs(url) ? "vcs" : url.StartsWith("file:", StringComparison.OrdinalIgnoreCase) ? "local" : "url", kind);
        }
        var spec = (match.Groups["paren"].Success ? match.Groups["paren"].Value : match.Groups["spec"].Value).Replace(" ", "", StringComparison.Ordinal).Replace("\t", "", StringComparison.Ordinal);
        return new("PyPI", normalized, spec.Length == 0 ? "*" : SafeVersion(spec), kind);
    }

    // pyproject.toml: PEP 621 ([project] dependencies / optional-dependencies), PEP 735 ([dependency-groups]),
    // Poetry ([tool.poetry.dependencies], grupos, dev-dependencies legado) e PDM ([tool.pdm.dev-dependencies]).
    // Projeto sem nenhuma dessas seções (só ferramentas) é lido com zero declarações.
    private static Result PyProject(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        var toml = TomlSubset.Parse(content);
        if (toml["project"] is JsonObject project)
        {
            Pep508List(project["dependencies"], "project", found, issues);
            if (project["optional-dependencies"] is JsonObject optional)
                foreach (var (group, list) in optional) WithGroup("optional", group, issues, kind => Pep508List(list, kind, found, issues));
            if (project["dynamic"] is JsonArray dynamic && dynamic.Any(item => item is JsonValue value && value.GetValueKind() == JsonValueKind.String && value.GetValue<string>() is "dependencies" or "optional-dependencies"))
                issues.Add("dependências declaradas como dinâmicas (definidas pelo backend de build)");
        }
        if (toml["dependency-groups"] is JsonObject groups)
            foreach (var (group, list) in groups)
                WithGroup("group", group, issues, kind =>
                {
                    if (list is not JsonArray items) { issues.Add("grupo de dependências não é lista"); return; }
                    foreach (var item in items)
                    {
                        if (item is JsonObject include && include.ContainsKey("include-group")) continue; // inclusão de outro grupo já listado
                        Pep508Item(item, kind, found, issues);
                    }
                });
        if (toml["tool"] is JsonObject tool)
        {
            if (tool["poetry"] is JsonObject poetry)
            {
                PoetryTable(poetry["dependencies"], "poetry", found, issues);
                if (poetry["dev-dependencies"] is not null) PoetryTable(poetry["dev-dependencies"], "poetry-group:dev", found, issues);
                if (poetry["group"] is JsonObject poetryGroups)
                    foreach (var (group, definition) in poetryGroups)
                        WithGroup("poetry-group", group, issues, kind => PoetryTable((definition as JsonObject)?["dependencies"], kind, found, issues));
            }
            if (tool["pdm"] is JsonObject { } pdm && pdm["dev-dependencies"] is JsonObject pdmDev)
                foreach (var (group, list) in pdmDev) WithGroup("pdm-dev", group, issues, kind => Pep508List(list, kind, found, issues));
        }
        return new(found, issues);
    }

    // Pipfile (pipenv): [packages] e [dev-packages]; valor "*", especificador ou tabela {version|git|path|file}.
    private static Result Pipfile(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        var toml = TomlSubset.Parse(content);
        foreach (var kind in new[] { "packages", "dev-packages" })
            if (toml[kind] is not null) PoetryTable(toml[kind], kind, found, issues, skipPython: false);
        return new(found, issues);
    }

    // Tabela nome → (versão | {version, git, path, url, file, workspace...}) usada por Poetry e Pipfile.
    private static void PoetryTable(JsonNode? node, string kind, List<Declared> found, List<string> issues, bool skipPython = true)
    {
        if (node is null) return;
        if (node is not JsonObject table) { issues.Add($"{kind}: seção não é tabela"); return; }
        foreach (var (name, value) in table)
        {
            if (skipPython && name.Equals("python", StringComparison.OrdinalIgnoreCase)) continue;
            if (!ValidName("PyPI", name)) { issues.Add($"{kind}: nome inválido"); continue; }
            var version = value switch
            {
                JsonValue text when text.GetValueKind() == JsonValueKind.String => SafeVersion(text.GetValue<string>()),
                JsonObject spec => ReferenceVersion(spec),
                JsonArray alternatives => MultipleConstraints(alternatives), // Poetry: restrições alternativas por marcador
                _ => null,
            };
            if (version is null) { issues.Add($"{kind}: valor não reconhecido"); continue; }
            found.Add(new("PyPI", NormalizePyPi(name), version, kind));
        }
    }

    private static string? MultipleConstraints(JsonArray alternatives)
    {
        var versions = new List<string>();
        foreach (var alternative in alternatives)
        {
            var version = alternative switch
            {
                JsonObject spec => ReferenceVersion(spec),
                JsonValue text when text.GetValueKind() == JsonValueKind.String => SafeVersion(text.GetValue<string>()),
                _ => null,
            };
            if (version is null) return null;
            if (!versions.Contains(version, StringComparer.Ordinal)) versions.Add(version);
        }
        return versions.Count == 0 ? null : SafeVersion(string.Join(" || ", versions));
    }

    // Tabela de dependência (Poetry, Pipfile, Cargo): versão declarada vence; senão o tipo de referência.
    internal static string? ReferenceVersion(JsonObject spec)
    {
        if (spec["version"] is JsonValue version && version.GetValueKind() == JsonValueKind.String) return SafeVersion(version.GetValue<string>());
        if (spec["workspace"] is JsonValue workspace && workspace.GetValueKind() == JsonValueKind.True) return "workspace";
        if (spec.ContainsKey("git") || spec.ContainsKey("hg") || spec.ContainsKey("svn") || spec.ContainsKey("bzr")) return "vcs";
        if (spec.ContainsKey("path") || spec.ContainsKey("file") && !IsUrl(spec["file"]?.ToString() ?? "")) return "local";
        if (spec.ContainsKey("url") || spec.ContainsKey("file")) return "url";
        if (spec.ContainsKey("registry") || spec.ContainsKey("features") || spec.ContainsKey("extras") || spec.ContainsKey("markers") || spec.ContainsKey("optional")) return "*";
        return null;
    }

    private static void Pep508List(JsonNode? node, string kind, List<Declared> found, List<string> issues)
    {
        if (node is null) return;
        if (node is not JsonArray list) { issues.Add($"{kind}: lista de dependências inválida"); return; }
        foreach (var item in list) Pep508Item(item, kind, found, issues);
    }

    private static void Pep508Item(JsonNode? item, string kind, List<Declared> found, List<string> issues)
    {
        if (item is JsonValue text && text.GetValueKind() == JsonValueKind.String && Pep508(text.GetValue<string>(), kind) is { } declared) found.Add(declared);
        else issues.Add($"{kind}: requisito PEP 508 não reconhecido");
    }

    private static void WithGroup(string prefix, string group, List<string> issues, Action<string> read)
    {
        var kind = prefix + ":" + group;
        if (!GroupKind().IsMatch(kind)) { issues.Add($"{prefix}: nome de grupo não exportável"); return; }
        read(kind);
    }

    private static string? EggName(string target)
    {
        var match = EggPattern().Match(target);
        return match.Success && ValidName("PyPI", match.Groups["name"].Value) ? NormalizePyPi(match.Groups["name"].Value) : null;
    }

    private static bool IsVcs(string target) => VcsPrefix().IsMatch(target);
    private static bool IsUrl(string target) => target.Contains("://", StringComparison.Ordinal);

    // Junta linhas terminadas em "\" (continuação do pip).
    private static IEnumerable<string> LogicalLines(string content)
    {
        var pending = "";
        foreach (var line in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (line.EndsWith('\\')) { pending += line[..^1] + " "; continue; }
            yield return pending + line;
            pending = "";
        }
        if (pending.Length > 0) yield return pending;
    }

    // Comentário do pip: "#" no início ou precedido de espaço (um "#" dentro de URL, como #egg=, fica).
    private static string StripComment(string line)
    {
        if (line.TrimStart().StartsWith('#')) return "";
        var index = line.IndexOf(" #", StringComparison.Ordinal);
        var tab = line.IndexOf("\t#", StringComparison.Ordinal);
        if (tab >= 0 && (index < 0 || tab < index)) index = tab;
        return index >= 0 ? line[..index] : line;
    }

    [GeneratedRegex(@"\A[v0-9A-Za-z.*^~<>|=!,:@ +_()\[\]-]{1,100}\z")] private static partial Regex SafeVersionPattern();
    [GeneratedRegex(@"\A(@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]{1,150}\z")] private static partial Regex NpmName();
    [GeneratedRegex(@"\A[A-Za-z0-9_.-]{1,150}\z")] private static partial Regex NuGetName();
    [GeneratedRegex(@"\A[A-Za-z0-9](?:[A-Za-z0-9._-]{0,148}[A-Za-z0-9])?\z")] private static partial Regex PyPiName();
    [GeneratedRegex(@"[-_.]+")] private static partial Regex PyPiSeparators();
    [GeneratedRegex(@"\A[a-z-]+:[A-Za-z0-9_.-]{1,40}\z")] private static partial Regex GroupKind();
    [GeneratedRegex(@"\A(?:[A-Za-z0-9_.-]*[-_.])?requirements(?:[-_.][A-Za-z0-9_.-]*)?\.(?:txt|in)\z", RegexOptions.IgnoreCase)] private static partial Regex RequirementsName();
    [GeneratedRegex(@"\A(?:-e|--editable)(?:\s+|=)(?<target>.+)\z")] private static partial Regex EditablePrefix();
    [GeneratedRegex(@"\A(?:-r|--requirement)(?:\s*=\s*|\s*)(?<target>[^\s=].*)\z")] private static partial Regex IncludePrefix();
    [GeneratedRegex(@"\s--?[A-Za-z][A-Za-z-]*(?:[=\s]\S+)?")] private static partial Regex PerRequirementOption();
    [GeneratedRegex(@"[#&]egg=(?<name>[A-Za-z0-9][A-Za-z0-9._-]*)")] private static partial Regex EggPattern();
    [GeneratedRegex(@"\A(?:git|hg|svn|bzr)\+", RegexOptions.IgnoreCase)] private static partial Regex VcsPrefix();
    [GeneratedRegex(@"\A(?<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[A-Za-z0-9._,\s-]*\])?\s*(?:@\s*(?<url>\S+)|\((?<paren>[^)]*)\)|(?<spec>(?:[<>=!~]=?|===)[^;]*))?\s*(?:;.*)?\z")] private static partial Regex Pep508Pattern();
}
