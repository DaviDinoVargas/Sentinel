using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;

namespace Sentinel.PluginHost.Checks;

// Leitor TOML 1.0 (subconjunto suficiente para manifestos de dependências: pyproject.toml, Pipfile,
// Cargo.toml, libs.versions.toml). Sem dependência externa e sem executar nada: produz uma árvore
// JsonObject. Cobre tabelas e tabelas-array, chaves simples/entre aspas/pontuadas, strings básicas e
// literais (inclusive multilinha), arrays multilinha com comentários e vírgula final, tabelas inline,
// booleanos; números e datas viram texto (os adaptadores só leem strings, booleanos e tabelas).
// Ambiguidade (chave ou tabela repetida, redefinição de valor) é erro: o adaptador marca o manifesto
// como não lido, em vez de escolher uma das definições em silêncio.
public static class TomlSubset
{
    private const int MaxDepth = 32;

    public static JsonObject Parse(string text)
    {
        if (text.Length > Sentinel.Contracts.SourceArchivePolicy.MaximumFileBytes) throw new FormatException("TOML acima do limite de tamanho.");
        return new Reader(text.Replace("\r\n", "\n", StringComparison.Ordinal)).Document();
    }

    private sealed class Reader(string text)
    {
        private int _at;
        private readonly HashSet<string> _explicitTables = new(StringComparer.Ordinal);
        private readonly HashSet<JsonObject> _inline = new(ReferenceEqualityComparer.Instance);
        private readonly HashSet<JsonArray> _tableArrays = new(ReferenceEqualityComparer.Instance);

        internal JsonObject Document()
        {
            var root = new JsonObject();
            var current = root;
            while (true)
            {
                SkipBlank(newlines: true);
                if (_at >= text.Length) return root;
                if (text[_at] == '[')
                {
                    var array = _at + 1 < text.Length && text[_at + 1] == '[';
                    _at += array ? 2 : 1;
                    var path = KeyPath();
                    SkipSpaces();
                    Expect(array ? "]]" : "]");
                    EndOfLine();
                    current = array ? AppendArrayTable(root, path) : OpenTable(root, path);
                    continue;
                }
                var keys = KeyPath();
                SkipSpaces();
                Expect("=");
                SkipSpaces();
                var value = Value(0);
                Assign(current, keys, value);
                EndOfLine();
            }
        }

        private JsonObject OpenTable(JsonObject root, List<string> path)
        {
            var name = string.Join('\u0001', path);
            if (!_explicitTables.Add(name)) throw new FormatException("Tabela TOML repetida.");
            return Navigate(root, path, createLast: true);
        }

        private JsonObject AppendArrayTable(JsonObject root, List<string> path)
        {
            var parent = Navigate(root, path[..^1], createLast: true);
            var last = path[^1];
            if (parent[last] is null) { var created = new JsonArray(); _tableArrays.Add(created); parent[last] = created; }
            if (parent[last] is not JsonArray array || !_tableArrays.Contains(array)) throw new FormatException("Tabela-array TOML sobre valor existente.");
            // Cada elemento novo abre um escopo novo: subtabelas [a.b] podem reaparecer sob o próximo [[a]].
            var prefix = string.Join('\u0001', path) + '\u0001';
            _explicitTables.RemoveWhere(name => name.StartsWith(prefix, StringComparison.Ordinal));
            var table = new JsonObject();
            array.Add(table);
            return table;
        }

        private JsonObject Navigate(JsonObject root, IReadOnlyList<string> path, bool createLast)
        {
            var node = root;
            for (var index = 0; index < path.Count; index++)
            {
                var key = path[index];
                switch (node[key])
                {
                    case null:
                        if (!createLast && index == path.Count - 1) throw new FormatException("Tabela TOML ausente.");
                        var created = new JsonObject();
                        node[key] = created;
                        node = created;
                        break;
                    case JsonObject existing when !_inline.Contains(existing):
                        node = existing;
                        break;
                    case JsonArray tables when _tableArrays.Contains(tables) && tables.Count > 0 && tables[^1] is JsonObject lastTable:
                        node = lastTable;
                        break;
                    default:
                        throw new FormatException("Tabela TOML sobre valor existente.");
                }
            }
            return node;
        }

        private void Assign(JsonObject table, List<string> keys, JsonNode value)
        {
            var parent = table;
            foreach (var key in keys[..^1])
            {
                if (parent[key] is null) parent[key] = new JsonObject();
                parent = parent[key] as JsonObject ?? throw new FormatException("Chave pontuada sobre valor existente.");
                if (_inline.Contains(parent)) throw new FormatException("Tabela inline não pode ser estendida.");
            }
            if (parent.ContainsKey(keys[^1])) throw new FormatException("Chave TOML repetida.");
            parent[keys[^1]] = value;
        }

        private List<string> KeyPath()
        {
            var keys = new List<string>();
            while (true)
            {
                SkipSpaces();
                keys.Add(Key());
                SkipSpaces();
                if (_at < text.Length && text[_at] == '.') { _at++; continue; }
                return keys;
            }
        }

        private string Key()
        {
            if (_at >= text.Length) throw new FormatException("Chave TOML ausente.");
            if (text[_at] == '"') return BasicString();
            if (text[_at] == '\'') return LiteralString();
            var start = _at;
            while (_at < text.Length && (char.IsAsciiLetterOrDigit(text[_at]) || text[_at] is '_' or '-')) _at++;
            if (_at == start) throw new FormatException("Chave TOML inválida.");
            return text[start.._at];
        }

        private JsonNode Value(int depth)
        {
            if (depth > MaxDepth) throw new FormatException("TOML aninhado demais.");
            if (_at >= text.Length) throw new FormatException("Valor TOML ausente.");
            switch (text[_at])
            {
                case '"':
                    return JsonValue.Create(Starts("\"\"\"") ? MultilineBasic() : BasicString());
                case '\'':
                    return JsonValue.Create(Starts("'''") ? MultilineLiteral() : LiteralString());
                case '[':
                    {
                        _at++;
                        var array = new JsonArray();
                        while (true)
                        {
                            SkipBlank(newlines: true);
                            if (_at < text.Length && text[_at] == ']') { _at++; return array; }
                            array.Add(Value(depth + 1));
                            SkipBlank(newlines: true);
                            if (_at < text.Length && text[_at] == ',') { _at++; continue; }
                            SkipBlank(newlines: true);
                            Expect("]");
                            return array;
                        }
                    }
                case '{':
                    {
                        _at++;
                        // Quebras de linha e vírgula final dentro da tabela inline seguem o TOML 1.1 (aceitas por leniência).
                        var table = new JsonObject();
                        SkipBlank(newlines: true);
                        if (_at < text.Length && text[_at] == '}') { _at++; _inline.Add(table); return table; }
                        while (true)
                        {
                            SkipBlank(newlines: true);
                            var keys = KeyPath();
                            SkipSpaces();
                            Expect("=");
                            SkipSpaces();
                            Assign(table, keys, Value(depth + 1));
                            SkipBlank(newlines: true);
                            if (_at < text.Length && text[_at] == ',')
                            {
                                _at++;
                                SkipBlank(newlines: true);
                                if (_at < text.Length && text[_at] == '}') { _at++; _inline.Add(table); return table; }
                                continue;
                            }
                            Expect("}");
                            _inline.Add(table);
                            return table;
                        }
                    }
                default:
                    {
                        var start = _at;
                        while (_at < text.Length && text[_at] is not (',' or ']' or '}' or '#' or '\n' or ' ' or '\t')) _at++;
                        var token = text[start.._at];
                        if (token.Length == 0) throw new FormatException("Valor TOML inválido.");
                        if (token == "true") return JsonValue.Create(true);
                        if (token == "false") return JsonValue.Create(false);
                        // Datas com hora separada por espaço ("1979-05-27 07:32:00") continuam no mesmo valor.
                        if (_at + 1 < text.Length && text[_at] == ' ' && char.IsAsciiDigit(text[_at + 1]) && token.Length == 10 && token[4] == '-')
                        {
                            var rest = _at + 1;
                            while (rest < text.Length && text[rest] is not (',' or ']' or '}' or '#' or '\n' or ' ' or '\t')) rest++;
                            token = text[start..rest];
                            _at = rest;
                        }
                        if (!token.All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '-' or '_' or '.' or ':' or 'T' or 'Z'))
                            throw new FormatException("Valor TOML inválido.");
                        return JsonValue.Create(token.ToString(CultureInfo.InvariantCulture));
                    }
            }
        }

        private string BasicString()
        {
            _at++;
            var builder = new StringBuilder();
            while (true)
            {
                if (_at >= text.Length || text[_at] == '\n') throw new FormatException("String TOML sem fim.");
                var c = text[_at++];
                if (c == '"') return builder.ToString();
                if (c == '\\') builder.Append(Escape()); else builder.Append(c);
            }
        }

        private string MultilineBasic()
        {
            _at += 3;
            if (_at < text.Length && text[_at] == '\n') _at++;
            var builder = new StringBuilder();
            while (true)
            {
                if (_at >= text.Length) throw new FormatException("String TOML sem fim.");
                if (Starts("\"\"\""))
                {
                    _at += 3;
                    // Até duas aspas extras logo antes do fechamento pertencem ao conteúdo.
                    for (var extra = 0; extra < 2 && _at < text.Length && text[_at] == '"'; extra++) { builder.Append('"'); _at++; }
                    return builder.ToString();
                }
                var c = text[_at++];
                if (c != '\\') { builder.Append(c); continue; }
                if (_at < text.Length && (text[_at] is '\n' or ' ' or '\t'))
                {
                    // Barra no fim da linha: remove a quebra e os espaços seguintes.
                    var look = _at;
                    while (look < text.Length && text[look] is ' ' or '\t') look++;
                    if (look < text.Length && text[look] == '\n')
                    {
                        _at = look;
                        while (_at < text.Length && text[_at] is ' ' or '\t' or '\n') _at++;
                        continue;
                    }
                }
                builder.Append(Escape());
            }
        }

        private string LiteralString()
        {
            _at++;
            var end = text.IndexOf('\'', _at);
            var newline = text.IndexOf('\n', _at);
            if (end < 0 || newline >= 0 && newline < end) throw new FormatException("String TOML sem fim.");
            var value = text[_at..end];
            _at = end + 1;
            return value;
        }

        private string MultilineLiteral()
        {
            _at += 3;
            if (_at < text.Length && text[_at] == '\n') _at++;
            var end = text.IndexOf("'''", _at, StringComparison.Ordinal);
            if (end < 0) throw new FormatException("String TOML sem fim.");
            while (end + 3 < text.Length && text[end + 3] == '\'') end++;
            var value = text[_at..end];
            _at = end + 3;
            return value;
        }

        private string Escape()
        {
            if (_at >= text.Length) throw new FormatException("Escape TOML inválido.");
            var c = text[_at++];
            switch (c)
            {
                case 'b': return "\b";
                case 't': return "\t";
                case 'n': return "\n";
                case 'f': return "\f";
                case 'r': return "\r";
                case 'e': return "\u001b";
                case '"': return "\"";
                case '\\': return "\\";
                case 'u':
                case 'U':
                    {
                        var length = c == 'u' ? 4 : 8;
                        if (_at + length > text.Length || !int.TryParse(text.AsSpan(_at, length), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var code)
                            || code is < 0 or > 0x10FFFF || code is >= 0xD800 and <= 0xDFFF) throw new FormatException("Escape TOML inválido.");
                        _at += length;
                        return char.ConvertFromUtf32(code);
                    }
                default: throw new FormatException("Escape TOML inválido.");
            }
        }

        private bool Starts(string token) => string.CompareOrdinal(text, _at, token, 0, token.Length) == 0;

        private void Expect(string token)
        {
            if (!Starts(token)) throw new FormatException($"TOML: esperado '{token}'.");
            _at += token.Length;
        }

        private void SkipSpaces()
        {
            while (_at < text.Length && text[_at] is ' ' or '\t') _at++;
        }

        private void SkipBlank(bool newlines)
        {
            while (_at < text.Length)
            {
                var c = text[_at];
                if (c is ' ' or '\t' || newlines && c == '\n') { _at++; continue; }
                if (c == '#') { while (_at < text.Length && text[_at] != '\n') _at++; continue; }
                return;
            }
        }

        private void EndOfLine()
        {
            SkipSpaces();
            if (_at < text.Length && text[_at] == '#') while (_at < text.Length && text[_at] != '\n') _at++;
            if (_at < text.Length && text[_at] != '\n') throw new FormatException("TOML: conteúdo inesperado no fim da linha.");
        }
    }
}
