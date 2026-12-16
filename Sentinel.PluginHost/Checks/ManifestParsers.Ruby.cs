using System.Text.RegularExpressions;

namespace Sentinel.PluginHost.Checks;

// RubyGems. Gemfile é Ruby: o adaptador reconhece só a DSL declarativa do Bundler (source, ruby, gemspec,
// git_source, gem, group/platforms/install_if/source/git/path com do...end) e marca o arquivo como incompleto
// quando encontra outra instrução (if, eval_gemfile, laços...). gem aceita restrições múltiplas e opções;
// git/github/path viram "vcs"/"local". O grupo do bloco (ou group:/groups: na própria linha) entra no kind.
// *.gemspec: add_dependency / add_runtime_dependency / add_development_dependency; o resto do gemspec é metadado.
public static partial class ManifestParsers
{
    private static Result Gemfile(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        var stack = new Stack<string?>(); // grupo aberto por bloco (null para blocos que não mudam o grupo)
        foreach (var raw in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            var line = RubyComment().Replace(raw, "").Trim();
            if (line.Length == 0) continue;
            if (line == "end")
            {
                if (stack.Count == 0) { issues.Add("end sem bloco"); continue; }
                stack.Pop();
                continue;
            }
            var block = RubyBlock().Match(line);
            if (block.Success)
            {
                var verb = block.Groups["verb"].Value;
                stack.Push(verb == "group" ? RubyGroups(block.Groups["args"].Value) : null);
                continue;
            }
            if (RubyIgnored().IsMatch(line)) continue;
            var gem = RubyGem().Match(line);
            if (!gem.Success) { issues.Add("instrução do Gemfile não reconhecida"); continue; }
            var name = gem.Groups["name"].Value;
            if (!ValidName("RubyGems", name)) { issues.Add("nome de gem inválido"); continue; }
            var rest = gem.Groups["rest"].Value;
            var constraints = RubyConstraint().Matches(rest).Select(match => match.Groups["value"].Value).ToArray();
            var version = RubyOption(rest, "git") || RubyOption(rest, "github") || RubyOption(rest, "gitlab") || RubyOption(rest, "bitbucket") ? "vcs"
                : RubyOption(rest, "path") ? "local"
                : constraints.Length == 0 ? "*" : SafeVersion(string.Join(", ", constraints));
            var inlineGroup = RubyInlineGroup().Match(rest);
            var group = inlineGroup.Success ? RubyGroups(inlineGroup.Groups["groups"].Value) : stack.FirstOrDefault(item => item is not null);
            var kind = group is null ? "default" : "group:" + group;
            if (!ValidKind("RubyGems", kind)) { issues.Add("grupo não exportável"); kind = "default"; }
            found.Add(new("RubyGems", name, version, kind));
        }
        if (stack.Count > 0) issues.Add("bloco sem end");
        return new(found, issues);
    }

    private static Result Gemspec(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        foreach (Match match in GemspecDependency().Matches(content))
        {
            var name = match.Groups["name"].Value;
            if (!ValidName("RubyGems", name)) { issues.Add("nome de gem inválido"); continue; }
            var constraints = RubyConstraint().Matches(match.Groups["rest"].Value).Select(constraint => constraint.Groups["value"].Value).ToArray();
            var kind = match.Groups["type"].Value == "development_" ? "gemspec-development" : "gemspec-runtime";
            found.Add(new("RubyGems", name, constraints.Length == 0 ? "*" : SafeVersion(string.Join(", ", constraints)), kind));
        }
        return new(found, issues);
    }

    // ":development, :test" ou "[:development, :test]" → "development.test" (ordem preservada).
    private static string? RubyGroups(string args)
    {
        var names = RubySymbol().Matches(args).Select(match => match.Groups["name"].Value).ToArray();
        return names.Length == 0 ? null : string.Join('.', names);
    }

    private static bool RubyOption(string rest, string option) => Regex.IsMatch(rest, @"(?:^|[,\s])(?::" + option + @"\s*=>|" + option + @":)");

    [GeneratedRegex(@"\s*#.*\z")] private static partial Regex RubyComment();
    [GeneratedRegex(@"\A(?<verb>group|platforms|platform|install_if|source|git|path|github)\b(?<args>.*?)\s+do(?:\s*\|[^|]*\|)?\z")] private static partial Regex RubyBlock();
    [GeneratedRegex(@"\A(?:source\s|ruby\s|ruby\(|gemspec\b|git_source\b|plugin\s|require\s)")] private static partial Regex RubyIgnored();
    [GeneratedRegex(@"\Agem\s*\(?\s*[""'](?<name>[^""']+)[""'](?<rest>.*?)\)?\z")] private static partial Regex RubyGem();
    [GeneratedRegex(@",\s*[""'](?<value>[~><=!]*\s*[0-9][0-9A-Za-z.\s-]*)[""']")] private static partial Regex RubyConstraint();
    [GeneratedRegex(@"(?:groups?:|:groups?\s*=>)\s*(?<groups>\[[^\]]*\]|:[A-Za-z_][A-Za-z0-9_]*)")] private static partial Regex RubyInlineGroup();
    [GeneratedRegex(@":(?<name>[A-Za-z_][A-Za-z0-9_]*)")] private static partial Regex RubySymbol();
    [GeneratedRegex(@"\.add_(?<type>runtime_|development_)?dependency\s*\(?\s*[""'](?<name>[^""']+)[""'](?<rest>[^\n)]*)")] private static partial Regex GemspecDependency();
    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\z")] private static partial Regex GemName();
}
