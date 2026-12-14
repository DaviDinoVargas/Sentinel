using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Sentinel.PluginHost.Checks;

// Ecossistema JVM (nome OSV "Maven", coordenada "groupId:artifactId"). Três fontes, todas lidas como texto:
//
// pom.xml — parent, dependencies (por scope), dependencyManagement (BOM com scope import), build plugins e
// extensions, e os mesmos blocos dentro de profiles. Propriedades ${...} são resolvidas com <properties> e
// project/parent version/groupId do próprio arquivo; o que vier de fora (pom pai, settings, -D) fica
// "não resolvida". Dependência sem versão usa a do dependencyManagement do mesmo arquivo; se não houver,
// "managed" (definida por parent/BOM). Classifier entra no qualificador do kind.
//
// build.gradle / build.gradle.kts — Gradle é um programa: o adaptador lê só os blocos dependencies { } e
// plugins { } e marca o arquivo como incompleto quando encontra instrução que não reconhece, em vez de
// fingir cobertura. Aceita notação "g:a:v", mapa (group/name/version, Groovy e Kotlin), platform() e
// enforcedPlatform(), variáveis definidas no próprio arquivo e plugins por id + version (exportados pela
// coordenada do marcador de plugin, id:id.gradle.plugin). Referências ao catálogo (libs.*) são lidas no próprio
// catálogo; project(...) é módulo interno; files()/fileTree() são binários locais sem coordenada (problema).
//
// gradle/*.versions.toml — catálogo de versões: [libraries] e [plugins] com version, version.ref e as formas
// rich (strictly/require/prefer).
public static partial class ManifestParsers
{
    private static readonly HashSet<string> MavenBaseKinds = new(StringComparer.Ordinal)
    {
        "compile", "provided", "runtime", "test", "system", "import", "management", "plugin", "extension", "parent",
        "gradle", "gradle-plugin", "catalog", "catalog-plugin",
    };

    internal static bool ValidMavenKind(string kind)
    {
        var colon = kind.IndexOf(':');
        var head = colon < 0 ? kind : kind[..colon];
        if (colon >= 0 && !MavenQualifier().IsMatch(kind[(colon + 1)..])) return false;
        return MavenBaseKinds.Contains(head) || head.StartsWith("profile-", StringComparison.Ordinal) && MavenBaseKinds.Contains(head["profile-".Length..]);
    }

    // ---------------- pom.xml ----------------

    private static Result MavenPom(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        var project = LoadXml(content).Root;
        if (project is null || project.Name.LocalName != "project") throw new FormatException("pom.xml sem elemento project.");
        var properties = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var property in Child(project, "properties")?.Elements() ?? []) properties[property.Name.LocalName] = property.Value.Trim();
        var parent = Child(project, "parent");
        void Alias(string key, string? value) { if (!string.IsNullOrWhiteSpace(value)) properties.TryAdd(key, value.Trim()); }
        Alias("project.version", Text(project, "version") ?? Text(parent, "version"));
        Alias("project.groupId", Text(project, "groupId") ?? Text(parent, "groupId"));
        Alias("project.artifactId", Text(project, "artifactId"));
        Alias("project.parent.version", Text(parent, "version"));
        Alias("project.parent.groupId", Text(parent, "groupId"));
        Alias("pom.version", properties.GetValueOrDefault("project.version"));
        Alias("version", properties.GetValueOrDefault("project.version"));

        if (parent is not null) AddMaven(parent, "parent", null, isParent: true);
        Section(project, null);
        foreach (var profile in Child(project, "profiles")?.Elements().Where(e => e.Name.LocalName == "profile") ?? [])
        {
            var id = Text(profile, "id") ?? "";
            if (!MavenQualifier().IsMatch(id)) { issues.Add("profile com id não exportável"); continue; }
            Section(profile, id);
        }
        return new(found, issues);

        void Section(XElement owner, string? profile)
        {
            var managed = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var dependency in Children(Child(Child(owner, "dependencyManagement"), "dependencies"), "dependency"))
            {
                var declared = AddMaven(dependency, Text(dependency, "scope") == "import" ? "import" : "management", profile, isParent: false);
                if (declared is not null && declared.Version is not ("managed" or Unresolved or NotExported)) managed.TryAdd(declared.Name, declared.Version);
            }
            foreach (var dependency in Children(Child(owner, "dependencies"), "dependency"))
            {
                var scope = Text(dependency, "scope") ?? "compile";
                if (scope is not ("compile" or "provided" or "runtime" or "test" or "system")) { issues.Add("scope desconhecido"); continue; }
                AddMaven(dependency, scope, profile, isParent: false, managed);
            }
            var build = Child(owner, "build");
            foreach (var plugin in Children(Child(build, "plugins"), "plugin")) AddMaven(plugin, "plugin", profile, isParent: false, defaultGroup: "org.apache.maven.plugins");
            foreach (var plugin in Children(Child(Child(build, "pluginManagement"), "plugins"), "plugin")) AddMaven(plugin, "management", profile, isParent: false, defaultGroup: "org.apache.maven.plugins");
            foreach (var extension in Children(Child(build, "extensions"), "extension")) AddMaven(extension, "extension", profile, isParent: false);
        }

        Declared? AddMaven(XElement element, string kind, string? profile, bool isParent, IReadOnlyDictionary<string, string>? managed = null, string? defaultGroup = null)
        {
            var group = Resolve(Text(element, "groupId") ?? defaultGroup);
            var artifact = Resolve(Text(element, "artifactId"));
            if (group is null or Unresolved || artifact is null or Unresolved) { issues.Add($"{kind}: coordenada não resolvida"); return null; }
            var name = group + ":" + artifact;
            if (!ValidName("Maven", name)) { issues.Add($"{kind}: coordenada inválida"); return null; }
            var rawVersion = Text(element, "version");
            var version = rawVersion is null
                ? managed?.GetValueOrDefault(name) ?? "managed"
                : Resolve(rawVersion) is { } resolved && resolved != Unresolved ? SafeVersion(resolved) : Unresolved;
            var qualifier = string.Join('.', new[] { profile, isParent ? null : Text(element, "classifier") }.Where(part => !string.IsNullOrEmpty(part)));
            if (qualifier.Length > 0 && !MavenQualifier().IsMatch(qualifier)) { issues.Add($"{kind}: qualificador não exportável"); qualifier = ""; }
            var fullKind = (profile is null ? kind : "profile-" + kind) + (qualifier.Length > 0 ? ":" + qualifier : "");
            var declared = new Declared("Maven", name, version, fullKind);
            found.Add(declared);
            return declared;
        }

        string? Resolve(string? value)
        {
            if (value is null) return null;
            for (var depth = 0; depth < 8 && value.Contains("${", StringComparison.Ordinal); depth++)
            {
                var unresolved = false;
                value = MavenProperty().Replace(value, match =>
                {
                    if (properties.TryGetValue(match.Groups["name"].Value, out var replacement)) return replacement;
                    unresolved = true;
                    return match.Value;
                });
                if (unresolved) return Unresolved;
            }
            return value.Contains("${", StringComparison.Ordinal) ? Unresolved : value.Trim();
        }
    }

    private static XElement? Child(XElement? parent, string name) => parent?.Elements().FirstOrDefault(e => e.Name.LocalName == name);
    private static IEnumerable<XElement> Children(XElement? parent, string name) => parent?.Elements().Where(e => e.Name.LocalName == name) ?? [];
    private static string? Text(XElement? parent, string name) => Child(parent, name)?.Value.Trim() is { Length: > 0 } value ? value : null;

    // ---------------- Gradle ----------------

    private static Result GradleBuild(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        var code = StripJvmComments(content);
        var variables = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (Match match in GradleVariable().Matches(code)) variables.TryAdd(match.Groups["name"].Value, match.Groups["value"].Value);

        foreach (var body in Blocks(code, "dependencies"))
            foreach (var statement in Statements(body))
                GradleDependency(statement);
        foreach (var body in Blocks(code, "plugins"))
            foreach (var statement in Statements(body))
                GradlePlugin(statement);
        return new(found, issues);

        void GradleDependency(string statement)
        {
            if (statement == "constraints") return; // bloco de restrições de versão: não declara dependência
            var match = GradleCall().Match(statement);
            if (!match.Success) { issues.Add("instrução de dependência não reconhecida"); return; }
            var configuration = match.Groups["conf"].Value;
            var argument = match.Groups["arg"].Value.Trim();
            var kind = "gradle";
            var platform = GradlePlatform().Match(argument);
            if (platform.Success) { kind = "gradle"; argument = platform.Groups["inner"].Value.Trim(); configuration += "." + platform.Groups["kind"].Value; }
            if (!GradleConfiguration().IsMatch(configuration)) { issues.Add("configuração não exportável"); return; }
            // kotlin("stdlib") é atalho para org.jetbrains.kotlin:kotlin-stdlib, versão dada pelo plugin Kotlin.
            if (KotlinShortcut().Match(argument) is { Success: true } shortcut)
            {
                Add("org.jetbrains.kotlin", "kotlin-" + shortcut.Groups["module"].Value, shortcut.Groups["version"].Success ? shortcut.Groups["version"].Value : null, kind, configuration);
                return;
            }
            if (GradleInternal().IsMatch(argument)) return; // project(":x"), libs.*, catálogo/bundle: lidos em outro lugar ou internos
            if (GradleFiles().IsMatch(argument)) { issues.Add("binário local sem coordenada"); return; }
            if (GradleString().Match(argument) is { Success: true } literal)
            {
                var parts = Interpolate(literal.Groups["text"].Value).Split(':');
                if (parts.Length is < 2 or > 4) { issues.Add("coordenada Gradle inválida"); return; }
                var classifier = parts.Length == 4 ? parts[3].Split('@')[0] : null;
                Add(parts[0], parts[1], parts.Length >= 3 ? parts[2].Split('@')[0] : null, kind, configuration + (classifier is null ? "" : "." + classifier));
                return;
            }
            var map = GradleMap(argument);
            if (map.TryGetValue("group", out var group) && map.TryGetValue("name", out var name))
            {
                Add(Interpolate(group), Interpolate(name), map.TryGetValue("version", out var version) ? Interpolate(version) : null, kind,
                    configuration + (map.TryGetValue("classifier", out var classifier) ? "." + Interpolate(classifier) : ""));
                return;
            }
            issues.Add("argumento de dependência não reconhecido");
        }

        void GradlePlugin(string statement)
        {
            var match = GradlePluginId().Match(statement);
            if (match.Success)
            {
                var id = match.Groups["id"].Value;
                var version = match.Groups["version"].Success ? Interpolate(match.Groups["version"].Value) : null;
                if (!id.Contains('.')) return; // plugins núcleo do Gradle (java, application...) não têm artefato externo
                Add(id, id + ".gradle.plugin", version, "gradle-plugin", null);
                return;
            }
            // kotlin("jvm") version "x" é o plugin org.jetbrains.kotlin.jvm.
            if (KotlinPlugin().Match(statement) is { Success: true } kotlin)
            {
                var id = "org.jetbrains.kotlin." + kotlin.Groups["module"].Value;
                Add(id, id + ".gradle.plugin", kotlin.Groups["version"].Success ? Interpolate(kotlin.Groups["version"].Value) : null, "gradle-plugin", null);
                return;
            }
            if (GradleCorePlugin().IsMatch(statement) || GradleCatalogPlugin().IsMatch(statement)) return;
            issues.Add("plugin não reconhecido");
        }

        void Add(string group, string artifact, string? version, string kind, string? qualifier)
        {
            var name = group + ":" + artifact;
            if (!ValidName("Maven", name)) { issues.Add("coordenada não exportável"); return; }
            var exported = version is null ? "managed" : version.Contains('$') ? Unresolved : SafeVersion(version);
            if (qualifier is not null && !MavenQualifier().IsMatch(qualifier)) { issues.Add("configuração não exportável"); return; }
            found.Add(new("Maven", name, exported, kind + (string.IsNullOrEmpty(qualifier) ? "" : ":" + qualifier)));
        }

        string Interpolate(string text) => GradleInterpolation().Replace(text, match =>
        {
            var key = match.Groups["braced"].Success ? match.Groups["braced"].Value : match.Groups["bare"].Value;
            return variables.TryGetValue(key, out var value) ? value : match.Value;
        });
    }

    // Corpo de cada bloco "nome { ... }" em qualquer nível (buildscript { dependencies { } } incluído).
    private static IEnumerable<string> Blocks(string code, string name)
    {
        foreach (Match match in Regex.Matches(code, @"(?<![\w.])" + Regex.Escape(name) + @"\s*\{"))
        {
            var start = match.Index + match.Length;
            var depth = 1; var index = start; char? quote = null;
            for (; index < code.Length && depth > 0; index++)
            {
                var c = code[index];
                if (quote is not null) { if (c == '\\') index++; else if (c == quote) quote = null; continue; }
                if (c is '"' or '\'') quote = c;
                else if (c == '{') depth++;
                else if (c == '}') depth--;
            }
            if (depth == 0) yield return code[start..(index - 1)];
        }
    }

    // Instruções de nível zero: separadas por quebra de linha ou ";" fora de parênteses/chaves/strings. Um fecho
    // de configuração ({ exclude ... }) logo após a dependência pertence a ela e é descartado.
    private static IEnumerable<string> Statements(string body)
    {
        var current = new StringBuilder(); var parens = 0; var braces = 0; char? quote = null;
        for (var index = 0; index < body.Length; index++)
        {
            var c = body[index];
            if (quote is not null)
            {
                if (braces == 0) current.Append(c);
                if (c == '\\' && index + 1 < body.Length) { index++; if (braces == 0) current.Append(body[index]); }
                else if (c == quote) quote = null;
                continue;
            }
            switch (c)
            {
                case '"' or '\'': quote = c; break;
                case '(' or '[': parens++; break;
                case ')' or ']': parens--; break;
                case '{': braces++; continue;
                case '}': braces--; continue;
            }
            if (braces > 0) continue;
            if ((c is '\n' or ';') && parens <= 0)
            {
                var statement = current.ToString().Trim();
                if (statement.Length > 0) yield return statement;
                current.Clear();
                continue;
            }
            current.Append(c);
        }
        var last = current.ToString().Trim();
        if (last.Length > 0) yield return last;
    }

    private static Dictionary<string, string> GradleMap(string argument)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (Match match in GradleMapEntry().Matches(argument)) map.TryAdd(match.Groups["key"].Value, match.Groups["value"].Value);
        return map;
    }

    // Remove comentários // e /* */ fora de strings (URLs entre aspas ficam intactas).
    private static string StripJvmComments(string content)
    {
        var builder = new StringBuilder(content.Length); char? quote = null;
        for (var index = 0; index < content.Length; index++)
        {
            var c = content[index];
            if (quote is not null)
            {
                builder.Append(c);
                if (c == '\\' && index + 1 < content.Length) builder.Append(content[++index]);
                else if (c == quote) quote = null;
                continue;
            }
            if (c is '"' or '\'') { quote = c; builder.Append(c); continue; }
            if (c == '/' && index + 1 < content.Length && content[index + 1] == '/') { while (index < content.Length && content[index] != '\n') index++; builder.Append('\n'); continue; }
            if (c == '/' && index + 1 < content.Length && content[index + 1] == '*')
            {
                var end = content.IndexOf("*/", index + 2, StringComparison.Ordinal);
                index = end < 0 ? content.Length : end + 1;
                builder.Append(' ');
                continue;
            }
            builder.Append(c);
        }
        return builder.ToString();
    }

    // ---------------- catálogo de versões ----------------

    private static Result VersionCatalog(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        var toml = TomlSubset.Parse(content);
        var versions = new Dictionary<string, string>(StringComparer.Ordinal);
        if (toml["versions"] is JsonObject declaredVersions)
            foreach (var (key, value) in declaredVersions)
                if (CatalogVersion(value) is { } version) versions[key] = version;
                else issues.Add("versão de catálogo não reconhecida");
        if (toml["libraries"] is JsonObject libraries)
            foreach (var (_, value) in libraries)
            {
                string? group = null, artifact = null, version = null;
                if (value is JsonValue text && text.GetValueKind() == JsonValueKind.String)
                {
                    var parts = text.GetValue<string>().Split(':');
                    if (parts.Length is 2 or 3) { group = parts[0]; artifact = parts[1]; version = parts.Length == 3 ? parts[2] : null; }
                }
                else if (value is JsonObject library)
                {
                    if (library["module"] is JsonValue module && module.GetValueKind() == JsonValueKind.String && module.GetValue<string>().Split(':') is { Length: 2 } coordinates)
                        (group, artifact) = (coordinates[0], coordinates[1]);
                    else { group = StringOf(library["group"]); artifact = StringOf(library["name"]); }
                    version = CatalogReference(library["version"], versions, out var missing);
                    if (missing) { issues.Add("version.ref sem versão declarada"); continue; }
                }
                if (group is null || artifact is null || !ValidName("Maven", group + ":" + artifact)) { issues.Add("biblioteca de catálogo inválida"); continue; }
                found.Add(new("Maven", group + ":" + artifact, version is null ? "managed" : SafeVersion(version), "catalog"));
            }
        if (toml["plugins"] is JsonObject plugins)
            foreach (var (_, value) in plugins)
            {
                string? id = null, version = null;
                if (value is JsonValue text && text.GetValueKind() == JsonValueKind.String && text.GetValue<string>().Split(':') is { Length: 2 } parts) (id, version) = (parts[0], parts[1]);
                else if (value is JsonObject plugin)
                {
                    id = StringOf(plugin["id"]);
                    version = CatalogReference(plugin["version"], versions, out var missing);
                    if (missing) { issues.Add("version.ref sem versão declarada"); continue; }
                }
                if (id is null || !ValidName("Maven", id + ":" + id + ".gradle.plugin")) { issues.Add("plugin de catálogo inválido"); continue; }
                found.Add(new("Maven", id + ":" + id + ".gradle.plugin", version is null ? "managed" : SafeVersion(version), "catalog-plugin"));
            }
        return new(found, issues);
    }

    private static string? StringOf(JsonNode? node) => node is JsonValue value && value.GetValueKind() == JsonValueKind.String ? value.GetValue<string>() : null;

    // version = "1.0" | { ref = "x" } (escrito como version.ref) | { strictly/require/prefer/reject }.
    private static string? CatalogReference(JsonNode? node, IReadOnlyDictionary<string, string> versions, out bool missing)
    {
        missing = false;
        if (node is null) return null;
        if (node is JsonObject table && StringOf(table["ref"]) is { } reference)
        {
            if (versions.TryGetValue(reference, out var resolved)) return resolved;
            missing = true;
            return null;
        }
        return CatalogVersion(node);
    }

    private static string? CatalogVersion(JsonNode? node) => node switch
    {
        JsonValue value when value.GetValueKind() == JsonValueKind.String => value.GetValue<string>(),
        JsonObject rich => StringOf(rich["strictly"]) is { } strictly ? "!!" + strictly
            : StringOf(rich["require"]) ?? StringOf(rich["prefer"]),
        _ => null,
    };

    [GeneratedRegex(@"\A[A-Za-z0-9_.-]{1,60}\z")] private static partial Regex MavenQualifier();
    [GeneratedRegex(@"\A[A-Za-z0-9_.-]{1,150}:[A-Za-z0-9_.-]{1,150}\z")] private static partial Regex MavenName();
    [GeneratedRegex(@"\$\{(?<name>[A-Za-z0-9_.-]+)\}")] private static partial Regex MavenProperty();
    [GeneratedRegex(@"(?:^|\n)\s*(?:(?:def|val|var|const\s+val)\s+|ext\.|extra\[""|project\.ext\.)?(?<name>[A-Za-z_][A-Za-z0-9_]*)(?:""\])?\s*(?::\s*String\s*)?=\s*[""'](?<value>[^""'$\n]{1,100})[""']")] private static partial Regex GradleVariable();
    [GeneratedRegex(@"\A(?<conf>[A-Za-z][A-Za-z0-9]*)\s*(?:\(\s*(?<arg>.*)\)|\s(?<arg>.+))\s*\z", RegexOptions.Singleline)] private static partial Regex GradleCall();
    [GeneratedRegex(@"\A(?<kind>platform|enforcedPlatform)\s*\(\s*(?<inner>.*)\)\z", RegexOptions.Singleline)] private static partial Regex GradlePlatform();
    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9]{0,40}(?:\.(?:platform|enforcedPlatform))?\z")] private static partial Regex GradleConfiguration();
    [GeneratedRegex(@"\A(?:project\s*\(|projects\.|libs\.|[A-Za-z]+Libs\.|gradleApi\(|localGroovy\(|gradleTestKit\()")] private static partial Regex GradleInternal();
    [GeneratedRegex(@"\A(?:files|fileTree)\s*\(")] private static partial Regex GradleFiles();
    [GeneratedRegex(@"\A[""'](?<text>[^""']+)[""']\z")] private static partial Regex GradleString();
    [GeneratedRegex(@"(?<key>group|name|version|classifier)\s*(?::|=)\s*[""'](?<value>[^""']*)[""']")] private static partial Regex GradleMapEntry();
    [GeneratedRegex(@"\$(?:\{(?<braced>[A-Za-z_][A-Za-z0-9_.]*)\}|(?<bare>[A-Za-z_][A-Za-z0-9_]*))")] private static partial Regex GradleInterpolation();
    [GeneratedRegex(@"\Aid\s*\(?\s*[""'](?<id>[A-Za-z0-9_.-]+)[""']\s*\)?(?:\s+version\s*\(?\s*[""'](?<version>[^""']+)[""']\s*\)?)?(?:\s+apply\s*\(?\s*(?:true|false)\s*\)?)?\z")] private static partial Regex GradlePluginId();
    [GeneratedRegex(@"\A(?:`[a-z-]+`|[a-z][a-zA-Z-]*)\z")] private static partial Regex GradleCorePlugin();
    [GeneratedRegex(@"\Akotlin\s*\(\s*[""'](?<module>[a-z][a-z0-9.-]*)[""']\s*(?:,\s*[""'](?<version>[^""']+)[""']\s*)?\)\z")] private static partial Regex KotlinShortcut();
    [GeneratedRegex(@"\Akotlin\s*\(\s*[""'](?<module>[a-z][a-z0-9.-]*)[""']\s*\)(?:\s+version\s*\(?\s*[""'](?<version>[^""']+)[""']\s*\)?)?(?:\s+apply\s*\(?\s*(?:true|false)\s*\)?)?\z")] private static partial Regex KotlinPlugin();
    [GeneratedRegex(@"\Aalias\s*\(\s*libs\.plugins\.[A-Za-z0-9_.]+\s*\)(?:\s+apply\s+(?:true|false))?\z")] private static partial Regex GradleCatalogPlugin();
}
