using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sentinel.PluginHost.Checks;

// Cargo.toml (crates.io). Seções: [dependencies], [dev-dependencies], [build-dependencies] (aceita também a grafia
// antiga com sublinhado), as mesmas sob [target.'cfg(...)'] e [workspace.dependencies]. Valor string é a
// versão; tabela usa version, workspace = true, git, path ou registry. "package = ..." renomeia: o pacote real é
// o exportado. O cfg do alvo entra no kind (saneado) para que a mesma crate em alvos diferentes não colida.
public static partial class ManifestParsers
{
    private static readonly string[] CargoSections = ["dependencies", "dev-dependencies", "build-dependencies"];

    private static Result CargoManifest(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        var toml = TomlSubset.Parse(content);
        foreach (var section in CargoSections) CargoTable(CargoSection(toml, section, issues), section, found, issues);
        if (toml["target"] is JsonObject targets)
            foreach (var (cfg, definition) in targets)
            {
                if (definition is not JsonObject target) { issues.Add("alvo inválido"); continue; }
                var label = CargoTargetLabel(cfg);
                foreach (var section in CargoSections)
                    CargoTable(CargoSection(target, section, issues), "target-" + section + ":" + label, found, issues);
            }
        if (toml["workspace"] is JsonObject workspace) CargoTable(workspace["dependencies"], "workspace", found, issues);
        return new(found, issues);
    }

    // dev-dependencies / dev_dependencies: o Cargo aceita as duas grafias; declarar as duas é ambíguo.
    private static JsonNode? CargoSection(JsonObject table, string section, List<string> issues)
    {
        var legacy = section.Replace('-', '_');
        if (legacy != section && table[section] is not null && table[legacy] is not null) issues.Add("seção declarada com as duas grafias");
        return table[section] ?? (legacy != section ? table[legacy] : null);
    }

    private static void CargoTable(JsonNode? node, string kind, List<Declared> found, List<string> issues)
    {
        if (node is null) return;
        if (node is not JsonObject table) { issues.Add($"{kind}: seção não é tabela"); return; }
        foreach (var (alias, value) in table)
        {
            var name = alias;
            string? version;
            switch (value)
            {
                case JsonValue text when text.GetValueKind() == JsonValueKind.String:
                    version = SafeVersion(text.GetValue<string>());
                    break;
                case JsonObject spec:
                    if (spec["package"] is JsonValue package && package.GetValueKind() == JsonValueKind.String) name = package.GetValue<string>();
                    version = ReferenceVersion(spec);
                    break;
                default:
                    version = null;
                    break;
            }
            if (!ValidName("crates.io", name) || version is null) { issues.Add($"{kind}: entrada inválida"); continue; }
            found.Add(new("crates.io", name, version, kind));
        }
    }

    // cfg(target_os = "linux") → cfg-target_os-linux; limitado ao formato aceito em kind.
    private static string CargoTargetLabel(string cfg)
    {
        var label = CargoLabelNoise().Replace(cfg, "-").Trim('-');
        if (label.Length > 40) label = label[..40].TrimEnd('-');
        return label.Length == 0 ? "target" : label;
    }

    [GeneratedRegex(@"\A[A-Za-z0-9_-]{1,64}\z")] private static partial Regex CrateName();
    [GeneratedRegex(@"[^A-Za-z0-9_.]+")] private static partial Regex CargoLabelNoise();
}
