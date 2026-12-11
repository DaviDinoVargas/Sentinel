using System.Text.RegularExpressions;

namespace Sentinel.PluginHost.Checks;

// go.mod (Go modules). Lê require (inclusive em bloco e com "// indirect"), replace e tool; ignora module, go,
// toolchain, exclude, retract e godebug, que não declaram dependências. replace muda o que é compilado:
// substituição por caminho local vira versão "local"; pela mesma origem em outra versão, "=>v…"; por outro
// módulo, o require fica com "replaced" e o módulo substituto entra como declaração própria (kind "replace"),
// porque é ele que entra na cadeia de suprimentos. Diretiva desconhecida marca o arquivo como incompleto.
public static partial class ManifestParsers
{
    private static Result GoMod(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        var requires = new List<(string Module, string Version, bool Indirect)>();
        var tools = new List<string>();
        var replacements = new Dictionary<string, string>(StringComparer.Ordinal);
        var versionedReplacements = new Dictionary<(string Module, string Version), string>();
        string? block = null;
        foreach (var raw in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            var indirect = GoIndirect().IsMatch(raw);
            var line = GoComment().Replace(raw, "").Trim();
            if (line.Length == 0) continue;
            if (block is not null)
            {
                if (line == ")") { block = null; continue; }
                GoDirective(block, line, indirect);
                continue;
            }
            var open = GoBlockOpen().Match(line);
            if (open.Success) { block = open.Groups["verb"].Value; continue; }
            var space = line.IndexOfAny([' ', '\t']);
            var verb = space < 0 ? line : line[..space];
            GoDirective(verb, space < 0 ? "" : line[(space + 1)..].Trim(), indirect);
        }
        if (block is not null) issues.Add("bloco sem fechamento");

        foreach (var (module, version, isIndirect) in requires)
        {
            var effective = versionedReplacements.TryGetValue((module, version), out var exact) ? exact
                : replacements.TryGetValue(module, out var any) ? any : SafeVersion(version);
            found.Add(new("Go", module, effective, isIndirect ? "require-indirect" : "require"));
        }
        foreach (var tool in tools)
            if (!requires.Any(item => tool == item.Module || tool.StartsWith(item.Module + "/", StringComparison.Ordinal)))
                issues.Add("tool sem require correspondente");
        return new(found, issues);

        void GoDirective(string verb, string arguments, bool indirect)
        {
            switch (verb)
            {
                case "module" or "go" or "toolchain" or "exclude" or "retract" or "godebug":
                    return;
                case "require":
                    {
                        var parts = Fields(arguments);
                        if (parts.Length == 2 && ValidName("Go", parts[0]) && GoVersion().IsMatch(parts[1])) requires.Add((parts[0], parts[1], indirect));
                        else issues.Add("require inválido");
                        return;
                    }
                case "tool":
                    {
                        var parts = Fields(arguments);
                        if (parts.Length == 1 && ValidName("Go", parts[0])) tools.Add(parts[0]);
                        else issues.Add("tool inválido");
                        return;
                    }
                case "replace":
                    {
                        var arrow = arguments.IndexOf("=>", StringComparison.Ordinal);
                        if (arrow < 0) { issues.Add("replace inválido"); return; }
                        var left = Fields(arguments[..arrow]); var right = Fields(arguments[(arrow + 2)..]);
                        if (left.Length is < 1 or > 2 || !ValidName("Go", left[0]) || right.Length is < 1 or > 2) { issues.Add("replace inválido"); return; }
                        string replacement;
                        if (right.Length == 1 && (right[0].StartsWith("./", StringComparison.Ordinal) || right[0].StartsWith("../", StringComparison.Ordinal) || Path.IsPathRooted(right[0])))
                            replacement = "local";
                        else if (right.Length == 2 && right[0] == left[0] && GoVersion().IsMatch(right[1]))
                            replacement = "=>" + right[1];
                        else if (right.Length == 2 && ValidName("Go", right[0]) && GoVersion().IsMatch(right[1]))
                        {
                            replacement = "replaced";
                            if (!found.Any(item => item.Kind == "replace" && item.Name == right[0] && item.Version == right[1])) found.Add(new("Go", right[0], right[1], "replace"));
                        }
                        else { issues.Add("replace inválido"); return; }
                        if (left.Length == 2) versionedReplacements[(left[0], left[1])] = replacement;
                        else replacements[left[0]] = replacement;
                        return;
                    }
                default:
                    issues.Add("diretiva go.mod desconhecida");
                    return;
            }
        }
    }

    private static string[] Fields(string text) =>
        text.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries).Select(part => part.Trim('"')).ToArray();

    [GeneratedRegex(@"//.*\z")] private static partial Regex GoComment();
    [GeneratedRegex(@"//\s*indirect\b")] private static partial Regex GoIndirect();
    [GeneratedRegex(@"\A(?<verb>require|replace|exclude|retract|tool|godebug)\s*\(\z")] private static partial Regex GoBlockOpen();
    [GeneratedRegex(@"\Av[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?\z")] private static partial Regex GoVersion();
    [GeneratedRegex(@"\A[a-z0-9][a-z0-9.-]*(?:\.[a-z]{2,})?(?:/[A-Za-z0-9._~-]+)*\z")] private static partial Regex GoModulePath();
}
