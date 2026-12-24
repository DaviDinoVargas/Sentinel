using System.Text;
using System.Text.RegularExpressions;

namespace Sentinel.PluginHost.Checks;

// Localiza chamadas de log em código-fonte e extrai os VALORES que cada chamada registra, sem executar nada:
// identificadores fora de strings e expressões interpoladas dentro delas (${x}, #{x}, $x em PHP/Kotlin,
// {x} em strings $"" do C# e f"" do Python). Texto literal da mensagem não é valor. Valor dentro de função de
// mascaramento/hash (mask, redact, hash, anonymize, sha256...) não conta como dado em claro.
//
// Logger = receptor cujo nome contém a palavra log/logger/logging (auditLog, _logger, LOG, Rails.logger, slog, logrus...)
// ou console/Console/Debug/Trace/System.out/System.err, chamado com método de log conhecido; mais error_log() do PHP.
// print()/puts/fmt.Print* ficam de fora: em scripts e CLIs geram ruído; limitação declarada pelo consumidor.
public static partial class LogStatementScanner
{
    public enum Language { CSharp, JavaScript, Python, Java, Kotlin, Go, Ruby, Php }

    public sealed record LogCall(int Line, string Receiver, string Method, string Arguments);
    public sealed record LoggedValue(string Expression, string Member);

    private static readonly HashSet<string> Methods = new(StringComparer.Ordinal)
    {
        "trace", "debug", "info", "information", "warn", "warning", "error", "critical", "fatal", "log", "verbose", "notice", "exception", "alert", "emergency",
        "printf", "println", "print", "write", "writeline", "logtrace", "logdebug", "loginformation", "loginfo", "logwarning", "logwarn", "logerror", "logcritical",
        "tracef", "debugf", "infof", "warnf", "warningf", "errorf", "fatalf", "panicf", "infow", "debugw", "warnw", "errorw", "infoln", "errorln", "warnln", "debugln",
        "msg", "traceinformation", "tracewarning", "traceerror",
    };

    private static readonly HashSet<string> LoggerWords = new(StringComparer.Ordinal) { "log", "logger", "logging", "slog", "logrus", "zerolog", "glog", "klog", "zap", "logs", "audit" };

    public static Language? LanguageOf(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".cs" => Language.CSharp,
        ".js" or ".jsx" or ".mjs" or ".cjs" or ".ts" or ".tsx" => Language.JavaScript,
        ".py" => Language.Python,
        ".java" or ".scala" or ".groovy" => Language.Java,
        ".kt" => Language.Kotlin,
        ".go" => Language.Go,
        ".rb" => Language.Ruby,
        ".php" => Language.Php,
        _ => null,
    };

    public static IEnumerable<LogCall> Find(string content, Language language) => FindCalls(content, language, (receiver, method) =>
        receiver.Length == 0 ? method == "error_log" && language == Language.Php : Methods.Contains(method.ToLowerInvariant()) && IsLogger(receiver));

    // Chamadas "receptor.método(...)" (ou função livre, receptor vazio) aceitas pelo filtro, com a linha e o texto dos argumentos.
    public static IEnumerable<LogCall> FindCalls(string content, Language language, Func<string, string, bool> accept)
    {
        var code = StripComments(content, language);
        var line = 1; var counted = 0;
        foreach (System.Text.RegularExpressions.Match match in CallStart().Matches(code))
        {
            for (; counted < match.Index; counted++) if (code[counted] == '\n') line++;
            if (!accept(match.Groups["receiver"].Value, match.Groups["method"].Value)) continue;
            var open = match.Index + match.Length - 1;
            var close = Closing(code, open);
            if (close < 0) continue;
            yield return new(line, match.Groups["receiver"].Value, match.Groups["method"].Value, code[(open + 1)..close]);
        }
    }

    // Último segmento do receptor (canal em "this._channel", "$this->channel", "Rails.logger").
    public static string LastSegment(string receiver) =>
        receiver.Split(['.', ':', '-', '>'], StringSplitOptions.RemoveEmptyEntries).LastOrDefault()?.Replace("()", "", StringComparison.Ordinal).TrimStart('$', '_') ?? "";

    private static bool IsLogger(string receiver)
    {
        var last = receiver.Split(['.', ':', '-', '>'], StringSplitOptions.RemoveEmptyEntries).LastOrDefault()?.Replace("()", "", StringComparison.Ordinal) ?? "";
        if (receiver.EndsWith("System.out", StringComparison.Ordinal) || receiver.EndsWith("System.err", StringComparison.Ordinal)) return true;
        if (last is "console" or "Console" or "Debug" or "Trace") return true;
        return PersonalDataNames.Words(last).Any(LoggerWords.Contains);
    }

    public static int ClosingParen(string code, int open) => Closing(code, open);

    // Parêntese de fechamento correspondente, ignorando parênteses dentro de strings. -1 se passar de 4000 caracteres.
    private static int Closing(string code, int open)
    {
        var depth = 0; char? quote = null;
        for (var index = open; index < code.Length && index - open < 4000; index++)
        {
            var c = code[index];
            if (quote is not null)
            {
                if (c == '\\') index++;
                else if (c == quote) quote = null;
                continue;
            }
            if (c is '"' or '\'' or '`') quote = c;
            else if (c == '(') depth++;
            else if (c == ')' && --depth == 0) return index;
        }
        return -1;
    }

    public static IEnumerable<LoggedValue> Values(string arguments, Language language)
    {
        var outside = new StringBuilder();
        for (var index = 0; index < arguments.Length; index++)
        {
            var c = arguments[index];
            if (c is not ('"' or '\'' or '`')) { outside.Append(c); continue; }
            var prefix = index > 0 ? arguments[index - 1] : ' ';
            var prefix2 = index > 1 ? arguments[index - 2] : ' ';
            var braces = c == '"' && (prefix == '$' || prefix2 == '$' && prefix == '@' || prefix == '@' && prefix2 == '$')
                || language == Language.Python && (prefix is 'f' or 'F' || prefix2 is 'f' or 'F' && prefix is 'r' or 'R');
            var dollar = c == '"' && language is Language.Php or Language.Kotlin;
            var end = index + 1;
            var literal = new StringBuilder();
            for (; end < arguments.Length && arguments[end] != c; end++)
            {
                if (arguments[end] == '\\' && end + 1 < arguments.Length) { literal.Append(arguments[end]).Append(arguments[end + 1]); end++; continue; }
                literal.Append(arguments[end]);
            }
            Interpolations(literal.ToString(), braces, dollar, outside);
            outside.Append(' ');
            index = end;
        }
        var text = outside.ToString();
        foreach (System.Text.RegularExpressions.Match chain in Chain().Matches(text))
        {
            var expression = chain.Value;
            var segments = expression.Split(['.', '?', '!', '-', '>', ':'], StringSplitOptions.RemoveEmptyEntries).Select(segment => segment.Trim('$', '@', '(', ')')).Where(segment => segment.Length > 0).ToArray();
            if (segments.Length == 0) continue;
            if (Masked(text, chain.Index)) continue;
            // Chamada de método: o membro relevante é o nome do método (getEmail()) e o resultado é o valor.
            yield return new(expression.Length > 120 ? expression[..120] : expression, segments[^1]);
        }
    }

    // Copia as expressões interpoladas da string para o texto avaliado; o restante do literal é descartado.
    private static void Interpolations(string literal, bool braces, bool dollar, StringBuilder outside)
    {
        foreach (System.Text.RegularExpressions.Match interpolation in InterpolatedBlock().Matches(literal)) outside.Append(' ').Append(interpolation.Groups["expr"].Value).Append(' ');
        if (braces)
            foreach (System.Text.RegularExpressions.Match placeholder in BracePlaceholder().Matches(literal))
                outside.Append(' ').Append(placeholder.Groups["expr"].Value.Split(':', ',')[0]).Append(' ');
        if (dollar)
            foreach (System.Text.RegularExpressions.Match variable in DollarVariable().Matches(literal)) outside.Append(' ').Append(variable.Groups["expr"].Value).Append(' ');
    }

    // A expressão está dentro dos parênteses de uma função de mascaramento/hash?
    private static bool Masked(string text, int position)
    {
        var depth = 0;
        for (var index = position - 1; index >= 0; index--)
        {
            var c = text[index];
            if (c == ')') depth++;
            else if (c == '(')
            {
                if (depth > 0) { depth--; continue; }
                var name = FunctionNameBefore(text, index);
                if (MaskFunction().IsMatch(name)) return true;
            }
        }
        return false;
    }

    private static string FunctionNameBefore(string text, int open)
    {
        var end = open;
        while (end > 0 && char.IsWhiteSpace(text[end - 1])) end--;
        var start = end;
        while (start > 0 && (char.IsLetterOrDigit(text[start - 1]) || text[start - 1] is '_' or '.' or '$')) start--;
        return text[start..end];
    }

    // Remove comentários fora de strings: // e /* */ nas linguagens de sintaxe C, # em Python/Ruby (e PHP).
    public static string StripComments(string content, Language language)
    {
        var hash = language is Language.Python or Language.Ruby or Language.Php;
        var slashes = language is not (Language.Python or Language.Ruby);
        var builder = new StringBuilder(content.Length); char? quote = null;
        for (var index = 0; index < content.Length; index++)
        {
            var c = content[index];
            if (quote is not null)
            {
                builder.Append(c);
                if (c == '\\' && index + 1 < content.Length) builder.Append(content[++index]);
                else if (c == quote || c == '\n' && quote != '`') quote = null;
                continue;
            }
            if (c is '"' or '\'' or '`') { quote = c; builder.Append(c); continue; }
            if (slashes && c == '/' && index + 1 < content.Length && content[index + 1] == '/' || hash && c == '#' && !(language == Language.Ruby && index + 1 < content.Length && content[index + 1] == '{'))
            {
                while (index < content.Length && content[index] != '\n') index++;
                builder.Append('\n');
                continue;
            }
            if (slashes && c == '/' && index + 1 < content.Length && content[index + 1] == '*')
            {
                var end = content.IndexOf("*/", index + 2, StringComparison.Ordinal);
                var stop = end < 0 ? content.Length : end + 2;
                foreach (var skipped in content.AsSpan(index, stop - index)) if (skipped == '\n') builder.Append('\n'); // preserva a numeração de linhas
                index = stop - 1;
                continue;
            }
            builder.Append(c);
        }
        return builder.ToString();
    }

    [GeneratedRegex(@"(?<![\w$.>:])(?:(?<receiver>[A-Za-z_$][\w$]*(?:\(\))?(?:(?:\.|->|::)[A-Za-z_$][\w$]*(?:\(\))?)*)(?:\.|->|::)(?<method>[A-Za-z_]\w*)|(?<method>error_log))\s*\(")] private static partial Regex CallStart();
    [GeneratedRegex(@"[$@]?[A-Za-z_][\w]*(?:\s*(?:\?\.|!\.|\.|->|::)\s*[A-Za-z_][\w]*)*(?:\s*\(\s*\))?")] private static partial Regex Chain();
    [GeneratedRegex(@"[$#]\{(?<expr>[^{}]{1,200})\}")] private static partial Regex InterpolatedBlock();
    [GeneratedRegex(@"(?<![{$#])\{(?<expr>[A-Za-z_][\w.?!\[\]""'()]{0,200})(?:[:,][^{}]*)?\}")] private static partial Regex BracePlaceholder();
    [GeneratedRegex(@"\$(?<expr>[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)*)")] private static partial Regex DollarVariable();
    [GeneratedRegex(@"(?i)(?:^|[._$])(?:\w*(?:mask|redact|hash|anonymi[sz]e|obfuscat|sanitiz|scrub|pseudonymi[sz]e|encrypt|digest|sha1|sha256|sha512|md5|truncat|fingerprint|censor|hide|partial|last4|lastfour|tokeniz)\w*)\z")] private static partial Regex MaskFunction();
}
