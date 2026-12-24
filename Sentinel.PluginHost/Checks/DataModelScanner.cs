using System.Text;
using System.Text.RegularExpressions;

namespace Sentinel.PluginHost.Checks;

// Extrai DECLARAÇÕES de colunas/campos persistidos do código-fonte, sem executar nada nem conectar a banco:
// SQL (CREATE TABLE / ALTER TABLE ADD), Prisma, Django, SQLAlchemy, migrações e schema.rb do Rails, migrações do
// Laravel, TypeORM, Mongoose/Sequelize, JPA/Hibernate (Java e Kotlin) e EF Core (classes expostas por DbSet<T>).
//
// Para cada coluna registra a proteção VISÍVEL na própria declaração: "encrypted" (tipo/conversor/anotação de cifra,
// ENCRYPTED WITH do Always Encrypted, pgp_sym_encrypt...), "binary" (tipo binário — pode guardar texto cifrado, não
// prova) ou nenhuma. Cifra configurada em outro lugar entra por CollectEncryptedNames (encrypts/attr_encrypted do Rails,
// cast 'encrypted' do Laravel, IsEncrypted/HasConversion do EF, listas de campos de plugins do Mongoose).
public static partial class DataModelScanner
{
    public sealed record Column(string File, int Line, string Framework, string Table, string Name, string Type, string? Protection);

    public static bool IsCandidate(string relativePath) => Path.GetExtension(relativePath).ToLowerInvariant() is
        ".sql" or ".prisma" or ".py" or ".rb" or ".php" or ".ts" or ".js" or ".mjs" or ".cjs" or ".java" or ".kt" or ".cs";

    public static IReadOnlyList<Column> Scan(string relativePath, string content)
    {
        var columns = new List<Column>();
        switch (Path.GetExtension(relativePath).ToLowerInvariant())
        {
            case ".sql": Sql(relativePath, content, columns); break;
            case ".prisma": Prisma(relativePath, content, columns); break;
            case ".py": Django(relativePath, content, columns); SqlAlchemy(relativePath, content, columns); break;
            case ".rb": Rails(relativePath, content, columns); break;
            case ".php": Laravel(relativePath, content, columns); break;
            case ".ts" or ".js" or ".mjs" or ".cjs": TypeOrm(relativePath, content, columns); ObjectSchemas(relativePath, content, columns); break;
            case ".java" or ".kt": Jpa(relativePath, content, columns); break;
        }
        return columns;
    }

    // ---------------- SQL ----------------

    private static void Sql(string file, string content, List<Column> columns)
    {
        var code = StripSqlComments(content);
        var lines = new LineIndex(code);
        foreach (Match table in CreateTable().Matches(code))
        {
            var open = table.Index + table.Length - 1;
            var close = Closing(code, open, '(', ')');
            if (close < 0) continue;
            var name = Unquote(table.Groups["name"].Value);
            foreach (var (start, part) in SplitTopLevel(code, open + 1, close))
            {
                var definition = SqlColumn().Match(part);
                if (!definition.Success || SqlKeywords.Contains(definition.Groups["col"].Value.ToLowerInvariant())) continue;
                var type = definition.Groups["type"].Value;
                var protection = EncryptedWith().IsMatch(part) ? "encrypted" : BinarySqlType().IsMatch(type) ? "binary" : null;
                columns.Add(new(file, lines.At(start + definition.Groups["col"].Index), "sql", name, Unquote(definition.Groups["col"].Value), type, protection));
            }
        }
        foreach (Match alter in AlterAdd().Matches(code))
        {
            if (SqlKeywords.Contains(alter.Groups["col"].Value.ToLowerInvariant())) continue;
            var type = alter.Groups["type"].Value;
            var tail = code.Substring(alter.Index, Math.Min(400, code.Length - alter.Index)).Split(';')[0];
            columns.Add(new(file, lines.At(alter.Index), "sql", Unquote(alter.Groups["table"].Value), Unquote(alter.Groups["col"].Value), type,
                EncryptedWith().IsMatch(tail) ? "encrypted" : BinarySqlType().IsMatch(type) ? "binary" : null));
        }
    }

    private static readonly HashSet<string> SqlKeywords = new(StringComparer.Ordinal)
        { "constraint", "primary", "foreign", "unique", "key", "index", "check", "exclude", "period", "like", "fulltext", "spatial", "column" };

    public static string StripSqlComments(string content)
    {
        var builder = new StringBuilder(content.Length); char? quote = null;
        for (var index = 0; index < content.Length; index++)
        {
            var c = content[index];
            if (quote is not null) { builder.Append(c); if (c == quote) quote = null; continue; }
            if (c is '\'' or '"') { quote = c; builder.Append(c); continue; }
            if (c == '-' && index + 1 < content.Length && content[index + 1] == '-')
            {
                while (index < content.Length && content[index] != '\n') index++;
                builder.Append('\n');
                continue;
            }
            if (c == '/' && index + 1 < content.Length && content[index + 1] == '*')
            {
                var end = content.IndexOf("*/", index + 2, StringComparison.Ordinal);
                var stop = end < 0 ? content.Length : end + 2;
                for (var skipped = index; skipped < stop; skipped++) if (content[skipped] == '\n') builder.Append('\n');
                index = stop - 1;
                continue;
            }
            builder.Append(c);
        }
        return builder.ToString();
    }

    // ---------------- Prisma ----------------

    private static void Prisma(string file, string content, List<Column> columns)
    {
        var lines = new LineIndex(content);
        foreach (Match model in PrismaModel().Matches(content))
        {
            var open = model.Index + model.Length - 1;
            var close = Closing(content, open, '{', '}');
            if (close < 0) continue;
            var offset = open + 1;
            foreach (var line in content[(open + 1)..close].Split('\n'))
            {
                var field = PrismaField().Match(line);
                if (field.Success && !line.TrimStart().StartsWith("@@", StringComparison.Ordinal) && !line.TrimStart().StartsWith("//", StringComparison.Ordinal))
                {
                    var type = field.Groups["type"].Value;
                    var protection = line.Contains("@encrypted", StringComparison.OrdinalIgnoreCase) ? "encrypted" : type == "Bytes" ? "binary" : null;
                    columns.Add(new(file, lines.At(offset), "prisma", model.Groups["name"].Value, field.Groups["name"].Value, type, protection));
                }
                offset += line.Length + 1;
            }
        }
    }

    // ---------------- Django / SQLAlchemy ----------------

    private static void Django(string file, string content, List<Column> columns)
    {
        if (!content.Contains("Field(", StringComparison.Ordinal)) return;
        foreach (var (name, bases, body, firstLine) in PythonClasses(content))
        {
            if (!bases.Contains("Model", StringComparison.Ordinal) && !bases.Contains("AbstractUser", StringComparison.Ordinal) && !bases.Contains("AbstractBaseUser", StringComparison.Ordinal)) continue;
            for (var index = 0; index < body.Length; index++)
            {
                var field = DjangoField().Match(body[index]);
                if (!field.Success) continue;
                var call = field.Groups["call"].Value;
                var type = field.Groups["type"].Value;
                var protection = call.Contains("ncrypt", StringComparison.Ordinal) ? "encrypted" : type == "BinaryField" ? "binary" : null;
                columns.Add(new(file, firstLine + index + 1, "django", name, field.Groups["name"].Value, type, protection));
            }
        }
    }

    private static void SqlAlchemy(string file, string content, List<Column> columns)
    {
        if (!content.Contains("Column(", StringComparison.Ordinal) && !content.Contains("mapped_column(", StringComparison.Ordinal)) return;
        foreach (var (name, _, body, firstLine) in PythonClasses(content))
        {
            var table = name;
            foreach (var line in body) if (TableName().Match(line) is { Success: true } tableName) { table = tableName.Groups["name"].Value; break; }
            for (var index = 0; index < body.Length; index++)
            {
                var field = AlchemyColumn().Match(body[index]);
                if (!field.Success) continue;
                var arguments = field.Groups["args"].Value;
                var type = AlchemyType().Match(arguments) is { Success: true } typed ? typed.Groups["type"].Value : "";
                var protection = Regex.IsMatch(arguments, "(?i)encrypt|pgp") ? "encrypted" : type is "LargeBinary" or "BLOB" or "BINARY" or "VARBINARY" ? "binary" : null;
                columns.Add(new(file, firstLine + index + 1, "sqlalchemy", table, field.Groups["name"].Value, type, protection));
            }
        }
    }

    // Classe Python com o corpo (linhas indentadas até a próxima linha de indentação menor ou igual).
    private static IEnumerable<(string Name, string Bases, string[] Body, int FirstLine)> PythonClasses(string content)
    {
        var lines = content.Split('\n');
        for (var index = 0; index < lines.Length; index++)
        {
            var header = PythonClass().Match(lines[index]);
            if (!header.Success) continue;
            var indent = header.Groups["indent"].Length;
            var end = index + 1;
            while (end < lines.Length && (lines[end].Trim().Length == 0 || lines[end].Length - lines[end].TrimStart().Length > indent)) end++;
            yield return (header.Groups["name"].Value, header.Groups["bases"].Value, lines[(index + 1)..end], index + 1);
        }
    }

    // ---------------- Rails ----------------

    private static void Rails(string file, string content, List<Column> columns)
    {
        if (!content.Contains("create_table", StringComparison.Ordinal) && !content.Contains("add_column", StringComparison.Ordinal)) return;
        var lines = content.Split('\n');
        for (var index = 0; index < lines.Length; index++)
        {
            if (AddColumn().Match(lines[index]) is { Success: true } added)
            {
                var type = added.Groups["type"].Value;
                columns.Add(new(file, index + 1, "rails", added.Groups["table"].Value, added.Groups["col"].Value, type, type == "binary" ? "binary" : null));
                continue;
            }
            var create = CreateTableRails().Match(lines[index]);
            if (!create.Success) continue;
            var indent = create.Groups["indent"].Length;
            var variable = create.Groups["var"].Value;
            for (var inner = index + 1; inner < lines.Length; inner++)
            {
                var line = lines[inner];
                if (EndLine().Match(line) is { Success: true } end && end.Groups["indent"].Length <= indent) break;
                var field = Regex.Match(line, $@"^\s*{Regex.Escape(variable)}\.(?<method>\w+)\s+[:""'](?<col>\w+)[""']?(?:\s*,\s*[:""'](?<type>\w+))?");
                if (!field.Success) continue;
                var method = field.Groups["method"].Value;
                if (method is "references" or "belongs_to" or "timestamps" or "index" or "remove" or "rename") continue;
                var type = method == "column" ? field.Groups["type"].Value : method;
                columns.Add(new(file, inner + 1, "rails", create.Groups["table"].Value, field.Groups["col"].Value, type, type == "binary" ? "binary" : null));
            }
        }
    }

    // ---------------- Laravel ----------------

    private static void Laravel(string file, string content, List<Column> columns)
    {
        if (!content.Contains("Schema::", StringComparison.Ordinal)) return;
        var lines = new LineIndex(content);
        foreach (Match schema in LaravelSchema().Matches(content))
        {
            var open = content.IndexOf('{', schema.Index + schema.Length);
            if (open < 0) continue;
            var close = Closing(content, open, '{', '}');
            if (close < 0) continue;
            foreach (Match field in LaravelColumn().Matches(content, open))
            {
                if (field.Index > close) break;
                var type = field.Groups["type"].Value;
                if (type.StartsWith("drop", StringComparison.Ordinal) || type.StartsWith("rename", StringComparison.Ordinal) || type is "index" or "unique" or "primary" or "foreign" or "fullText" or "spatialIndex") continue;
                columns.Add(new(file, lines.At(field.Index), "laravel", schema.Groups["table"].Value, field.Groups["col"].Value, type, type == "binary" ? "binary" : null));
            }
        }
    }

    // ---------------- TypeORM / Mongoose / Sequelize ----------------

    private static void TypeOrm(string file, string content, List<Column> columns)
    {
        if (!content.Contains("@Entity", StringComparison.Ordinal)) return;
        var lines = new LineIndex(content);
        var entity = TypeOrmEntity().Match(content);
        var table = entity.Success ? (entity.Groups["table"].Success ? entity.Groups["table"].Value : entity.Groups["class"].Value) : Path.GetFileNameWithoutExtension(file);
        foreach (Match field in TypeOrmColumn().Matches(content))
        {
            var options = field.Groups["opts"].Value;
            var type = field.Groups["type"].Value.Trim();
            var protection = Regex.IsMatch(options, "(?i)encrypt|cipher") ? "encrypted"
                : Regex.IsMatch(options, @"(?i)\b(?:bytea|blob|varbinary|binary|longblob)\b") || type == "Buffer" ? "binary" : null;
            columns.Add(new(file, lines.At(field.Groups["name"].Index), "typeorm", table, field.Groups["name"].Value, type, protection));
        }
    }

    private static void ObjectSchemas(string file, string content, List<Column> columns)
    {
        var mongoose = content.Contains("mongoose", StringComparison.Ordinal) || content.Contains("Schema(", StringComparison.Ordinal) && content.Contains("mongo", StringComparison.OrdinalIgnoreCase);
        var sequelize = content.Contains("sequelize", StringComparison.OrdinalIgnoreCase) || content.Contains("DataTypes.", StringComparison.Ordinal);
        if (!mongoose && !sequelize) return;
        var lines = new LineIndex(content);
        foreach (Match start in SchemaStart().Matches(content))
        {
            var kind = start.Groups["kind"].Value;
            if (kind is "define" or "init" && !sequelize || kind == "Schema" && !mongoose) continue;
            var open = content.IndexOf('{', start.Index + start.Length);
            if (open < 0 || open - (start.Index + start.Length) > 200) continue;
            var close = Closing(content, open, '{', '}');
            if (close < 0) continue;
            var table = start.Groups["model"].Success ? start.Groups["model"].Value
                : start.Groups["variable"].Success ? start.Groups["variable"].Value : Path.GetFileNameWithoutExtension(file);
            foreach (var (keyIndex, key, value) in TopLevelKeys(content, open, close))
            {
                var protection = value.Contains("ncrypt", StringComparison.Ordinal) ? "encrypted" : Regex.IsMatch(value, @"\b(?:Buffer|BLOB)\b") ? "binary" : null;
                var type = TypeHint().Match(value) is { Success: true } hint ? hint.Value : "";
                columns.Add(new(file, lines.At(keyIndex), mongoose && kind == "Schema" ? "mongoose" : "sequelize", table, key, type, protection));
            }
        }
    }

    // Chaves de primeiro nível de um literal de objeto JS, com o texto do valor (até 200 caracteres).
    private static IEnumerable<(int Index, string Key, string Value)> TopLevelKeys(string content, int open, int close)
    {
        var depth = 0; char? quote = null; var expectKey = true;
        for (var index = open; index < close; index++)
        {
            var c = content[index];
            if (quote is not null) { if (c == '\\') index++; else if (c == quote) quote = null; continue; }
            if (depth == 1 && expectKey && !char.IsWhiteSpace(c) && c != ',')
            {
                var key = ObjectKey().Match(content, index);
                expectKey = false;
                if (key.Success && key.Index == index)
                {
                    var valueStart = key.Index + key.Length;
                    var valueEnd = valueStart; var innerDepth = 0; char? innerQuote = null;
                    for (; valueEnd < close; valueEnd++)
                    {
                        var v = content[valueEnd];
                        if (innerQuote is not null) { if (v == '\\') valueEnd++; else if (v == innerQuote) innerQuote = null; continue; }
                        if (v is '"' or '\'' or '`') innerQuote = v;
                        else if (v is '{' or '[' or '(') innerDepth++;
                        else if (v is '}' or ']' or ')') innerDepth--;
                        else if (v == ',' && innerDepth == 0) break;
                    }
                    var value = content[valueStart..valueEnd];
                    yield return (index, key.Groups["key"].Value, value.Length > 200 ? value[..200] : value);
                    index = valueEnd - 1;
                    continue;
                }
            }
            if (c is '"' or '\'' or '`') quote = c;
            else if (c is '{' or '[' or '(') { depth++; if (depth == 1) expectKey = true; }
            else if (c is '}' or ']' or ')') depth--;
            else if (c == ',' && depth == 1) expectKey = true;
        }
    }

    // ---------------- JPA / Hibernate ----------------

    private static void Jpa(string file, string content, List<Column> columns)
    {
        if (!content.Contains("@Entity", StringComparison.Ordinal)) return;
        var kotlin = file.EndsWith(".kt", StringComparison.OrdinalIgnoreCase);
        var lines = content.Split('\n');
        var table = JpaTable().Match(content) is { Success: true } named ? named.Groups["table"].Value
            : JpaClass().Match(content) is { Success: true } type ? type.Groups["name"].Value : Path.GetFileNameWithoutExtension(file);
        for (var index = 0; index < lines.Length; index++)
        {
            var field = (kotlin ? KotlinProperty() : JavaField()).Match(lines[index]);
            if (!field.Success || lines[index].Contains(" static ", StringComparison.Ordinal)) continue;
            var context = Annotations(lines, index, '@');
            var fieldType = field.Groups["type"].Value.Trim();
            var protection = Regex.IsMatch(context, @"(?i)crypt|cipher|ColumnTransformer|pgp_sym") ? "encrypted" : fieldType is "byte[]" or "ByteArray" or "Byte[]" ? "binary" : null;
            columns.Add(new(file, index + 1, "jpa", table, field.Groups["name"].Value, fieldType, protection));
        }
    }

    // ---------------- EF Core ----------------

    public static void CollectEntityNames(string relativePath, string content, ISet<string> names)
    {
        if (!relativePath.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)) return;
        foreach (Match match in EntityReference().Matches(content)) names.Add(match.Groups["name"].Value);
    }

    public static IReadOnlyList<Column> EfCore(string file, string content, IReadOnlySet<string> entities)
    {
        var columns = new List<Column>();
        if (entities.Count == 0 || !file.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)) return columns;
        var lineIndex = new LineIndex(content);
        foreach (Match type in CSharpClass().Matches(content))
        {
            var name = type.Groups["name"].Value;
            if (!entities.Contains(name)) continue;
            var open = content.IndexOf('{', type.Index + type.Length);
            if (open < 0) continue;
            var close = Closing(content, open, '{', '}');
            if (close < 0) continue;
            var table = CSharpTable().Match(content, Math.Max(0, type.Index - 300), type.Index - Math.Max(0, type.Index - 300)) is { Success: true } attribute ? attribute.Groups["table"].Value : name;
            var body = content[(open + 1)..close].Split('\n');
            var offset = open + 1;
            for (var index = 0; index < body.Length; index++)
            {
                var property = CSharpProperty().Match(body[index]);
                if (property.Success)
                {
                    var context = Annotations(body, index, '[');
                    var propertyType = property.Groups["type"].Value.Trim();
                    var protection = Regex.IsMatch(context, "(?i)crypt|protect|cipher") ? "encrypted" : propertyType is "byte[]" or "byte[]?" ? "binary" : null;
                    columns.Add(new(file, lineIndex.At(offset), "efcore", table, property.Groups["name"].Value, propertyType, protection));
                }
                offset += body[index].Length + 1;
            }
        }
        return columns;
    }

    // ---------------- Cifra e hash configurados fora da declaração ----------------

    // Nomes de atributo cifrados por configuração do modelo, normalizados (minúsculas, só letras e dígitos).
    public static void CollectEncryptedNames(string content, ISet<string> names)
    {
        foreach (Match match in RailsEncrypts().Matches(content))
            foreach (Match symbol in RubySymbol().Matches(match.Groups["list"].Value)) names.Add(Normalize(symbol.Groups["name"].Value));
        foreach (Match match in LaravelEncryptedCast().Matches(content)) names.Add(Normalize(match.Groups["name"].Value));
        foreach (Match match in EfEncryptedProperty().Matches(content)) names.Add(Normalize(match.Groups["name"].Value));
        foreach (Match match in EncryptedFieldList().Matches(content))
            foreach (Match quoted in QuotedName().Matches(match.Groups["list"].Value)) names.Add(Normalize(quoted.Groups["name"].Value));
    }

    // Uso de biblioteca ou mecanismo de hash de senha em qualquer ponto do código ou dos manifestos.
    public static void CollectPasswordHashing(string content, ISet<string> indicators)
    {
        foreach (Match match in PasswordHashing().Matches(content)) indicators.Add(match.Value.ToLowerInvariant());
        if (LaravelHashedCast().IsMatch(content)) indicators.Add("cast hashed");
    }

    public static string Normalize(string name)
    {
        var builder = new StringBuilder(name.Length);
        foreach (var c in name) if (char.IsLetterOrDigit(c)) builder.Append(char.ToLowerInvariant(c));
        return builder.ToString();
    }

    // ---------------- utilitários ----------------

    private static string Annotations(string[] lines, int index, char marker)
    {
        var builder = new StringBuilder(lines[index]);
        for (var previous = index - 1; previous >= 0 && index - previous <= 8; previous--)
        {
            var trimmed = lines[previous].Trim();
            if (trimmed.Length == 0) continue;
            // Linha que termina instrução (campo/propriedade anterior, "{ get; set; }", "= x;") não é anotação deste campo.
            if (trimmed.EndsWith(';') || trimmed.EndsWith('}') || trimmed.EndsWith('{')) break;
            if (trimmed[0] != marker && !trimmed.StartsWith(")", StringComparison.Ordinal) && !trimmed.EndsWith(",", StringComparison.Ordinal) && !trimmed.EndsWith("(", StringComparison.Ordinal)) break;
            builder.Insert(0, trimmed + "\n");
        }
        return builder.ToString();
    }

    private static int Closing(string code, int open, char opening, char closing)
    {
        var depth = 0; char? quote = null;
        for (var index = open; index < code.Length; index++)
        {
            var c = code[index];
            if (quote is not null) { if (c == '\\') index++; else if (c == quote) quote = null; continue; }
            if (c is '"' or '\'' or '`') quote = c;
            else if (c == opening) depth++;
            else if (c == closing && --depth == 0) return index;
        }
        return -1;
    }

    private static IEnumerable<(int Start, string Part)> SplitTopLevel(string code, int start, int end)
    {
        var depth = 0; char? quote = null; var partStart = start;
        for (var index = start; index < end; index++)
        {
            var c = code[index];
            if (quote is not null) { if (c == quote) quote = null; continue; }
            if (c is '\'' or '"' or '`') quote = c;
            else if (c == '(') depth++;
            else if (c == ')') depth--;
            else if (c == ',' && depth == 0) { yield return (partStart, code[partStart..index]); partStart = index + 1; }
        }
        if (partStart < end) yield return (partStart, code[partStart..end]);
    }

    private static string Unquote(string name)
    {
        var last = name.Split('.').Last();
        return last.Trim('"', '`', '[', ']');
    }

    private sealed class LineIndex(string content)
    {
        private readonly int[] _newlines = content.Select((c, i) => (c, i)).Where(item => item.c == '\n').Select(item => item.i).ToArray();
        public int At(int position)
        {
            var found = Array.BinarySearch(_newlines, position);
            return (found >= 0 ? found : ~found) + 1;
        }
    }

    [GeneratedRegex(@"(?i)\bcreate\s+(?:(?:global\s+|local\s+)?(?:temporary|temp)\s+|unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?(?<name>[\w.""`\[\]]+)\s*\(")] private static partial Regex CreateTable();
    [GeneratedRegex(@"^\s*(?<col>""[^""]+""|`[^`]+`|\[[^\]]+\]|\w+)\s+(?<type>[A-Za-z_][\w ]*?)(?=\s*\(|\s|$)")] private static partial Regex SqlColumn();
    [GeneratedRegex(@"(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?<table>[\w.""`\[\]]+)\s+add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?(?<col>""[^""]+""|`[^`]+`|\[[^\]]+\]|\w+)\s+(?<type>[A-Za-z_]\w*)")] private static partial Regex AlterAdd();
    [GeneratedRegex(@"(?i)\bENCRYPTED\s+WITH\b|pgp_sym_encrypt|aes_encrypt")] private static partial Regex EncryptedWith();
    [GeneratedRegex(@"(?i)\A(?:bytea|varbinary|binary|blob|longblob|mediumblob|tinyblob|image|raw|long\s+raw)\b")] private static partial Regex BinarySqlType();
    [GeneratedRegex(@"(?m)^\s*model\s+(?<name>\w+)\s*\{")] private static partial Regex PrismaModel();
    [GeneratedRegex(@"^\s*(?<name>[A-Za-z_]\w*)\s+(?<type>[A-Za-z_]\w*)(?:\[\])?\??(?:\s|$)")] private static partial Regex PrismaField();
    [GeneratedRegex(@"^(?<indent>[ \t]*)class\s+(?<name>\w+)\s*(?:\((?<bases>[^)]*)\))?\s*:")] private static partial Regex PythonClass();
    [GeneratedRegex(@"^\s+(?<name>[A-Za-z_]\w*)\s*=\s*(?<call>(?:[\w.]+\(\s*)*?(?:[\w]+\.)?(?<type>\w*Field)\()")] private static partial Regex DjangoField();
    [GeneratedRegex(@"^\s+__tablename__\s*=\s*['""](?<name>[\w.]+)['""]")] private static partial Regex TableName();
    [GeneratedRegex(@"^\s+(?<name>[A-Za-z_]\w*)\s*(?::\s*[^=\n]+)?=\s*(?:\w+\.)?(?:Column|mapped_column)\((?<args>.*)$")] private static partial Regex AlchemyColumn();
    [GeneratedRegex(@"^\s*(?:['""][^'""]*['""]\s*,\s*)?(?:\w+\.)?(?<type>[A-Za-z_]\w*)")] private static partial Regex AlchemyType();
    [GeneratedRegex(@"^(?<indent>\s*)create_table\s+[:""'](?<table>\w+)[""']?[^\n]*?\bdo\s*\|(?<var>\w+)\|")] private static partial Regex CreateTableRails();
    [GeneratedRegex(@"^\s*add_column\s+[:""'](?<table>\w+)[""']?\s*,\s*[:""'](?<col>\w+)[""']?\s*,\s*[:""'](?<type>\w+)")] private static partial Regex AddColumn();
    [GeneratedRegex(@"^(?<indent>\s*)end\b")] private static partial Regex EndLine();
    [GeneratedRegex(@"Schema::(?:create|table)\(\s*['""](?<table>[\w.]+)['""]")] private static partial Regex LaravelSchema();
    [GeneratedRegex(@"\$table->(?<type>\w+)\(\s*['""](?<col>\w+)['""]")] private static partial Regex LaravelColumn();
    [GeneratedRegex(@"@Entity\(\s*(?:\{[^}]*?name\s*:\s*)?(?:['""](?<table>[\w.]+)['""])?[^)]*\)[\s\S]{0,400}?class\s+(?<class>\w+)")] private static partial Regex TypeOrmEntity();
    [GeneratedRegex(@"@(?:Column|PrimaryColumn)\s*\((?<opts>[^()]*(?:\([^()]*\)[^()]*)*)\)\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:(?:public|private|protected|readonly|declare)\s+)*(?<name>\w+)\s*[!?]?\s*:\s*(?<type>[\w\[\]<>| .]+)")] private static partial Regex TypeOrmColumn();
    [GeneratedRegex(@"(?:(?<variable>\w+)\s*=\s*)?(?:new\s+(?:mongoose\.)?(?<kind>Schema)\s*(?:<[^>]*>)?\s*\(|\.(?<kind>define)\s*\(\s*['""](?<model>\w+)['""]\s*,|\b(?<model>\w+)\.(?<kind>init)\s*\()")] private static partial Regex SchemaStart();
    [GeneratedRegex(@"\G(?:['""](?<key>[\w$]+)['""]|(?<key>[A-Za-z_$][\w$]*))\s*:")] private static partial Regex ObjectKey();
    [GeneratedRegex(@"(?:DataTypes|Sequelize|Schema\.Types|mongoose\.Schema\.Types)\.\w+|\b(?:String|Number|Date|Boolean|Buffer|ObjectId|Mixed|Map)\b")] private static partial Regex TypeHint();
    [GeneratedRegex(@"@Table\s*\(\s*name\s*=\s*""(?<table>[\w.]+)""")] private static partial Regex JpaTable();
    [GeneratedRegex(@"\bclass\s+(?<name>\w+)")] private static partial Regex JpaClass();
    [GeneratedRegex(@"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:private|protected|public)\s+(?:final\s+|transient\s+)*(?<type>[\w<>\[\], .?]+?)\s+(?<name>[a-zA-Z_]\w*)\s*(?:=[^;]*)?;")] private static partial Regex JavaField();
    [GeneratedRegex(@"^\s*(?:@[\w.:]+(?:\([^)]*\))?\s+)*(?:(?:private|protected|public|internal|override|open|lateinit)\s+)*(?:val|var)\s+(?<name>[a-zA-Z_]\w*)\s*:\s*(?<type>[\w<>?, .\[\]]+?)\s*(?:=|,|\)|$)")] private static partial Regex KotlinProperty();
    [GeneratedRegex(@"\bDbSet<\s*(?<name>\w+)\s*>|\bEntity<\s*(?<name>\w+)\s*>\s*\(")] private static partial Regex EntityReference();
    [GeneratedRegex(@"\b(?:class|record)\s+(?<name>\w+)\b")] private static partial Regex CSharpClass();
    [GeneratedRegex(@"\[Table\(\s*""(?<table>[\w.]+)""")] private static partial Regex CSharpTable();
    [GeneratedRegex(@"^\s*(?:\[[^\]]*\]\s*)*public\s+(?:(?:virtual|required|override|new)\s+)*(?<type>[\w<>\[\]?,. ]+?)\s+(?<name>[A-Za-z_]\w*)\s*\{\s*(?:get|init|set)")] private static partial Regex CSharpProperty();
    [GeneratedRegex(@"(?m)^\s*(?:encrypts|attr_encrypted|has_encrypted|lockbox_encrypts)\s+(?<list>:\w+(?:\s*,\s*:\w+)*)")] private static partial Regex RailsEncrypts();
    [GeneratedRegex(@":(?<name>\w+)")] private static partial Regex RubySymbol();
    [GeneratedRegex(@"['""](?<name>\w+)['""]\s*=>\s*(?:['""]encrypted(?::[\w,\\]+)?['""]|\\?(?:[\w\\]*\\)?AsEncrypted\w*::class)")] private static partial Regex LaravelEncryptedCast();
    [GeneratedRegex(@"(?s)Property\(\s*\w+\s*=>\s*\w+\.(?<name>\w+)\s*\)(?:(?!;).){0,300}?(?:IsEncrypted|Encrypt|Protect|Cipher)")] private static partial Regex EfEncryptedProperty();
    [GeneratedRegex(@"(?i)(?:encryptedFields|fieldsToEncrypt|encrypted_fields|encryptFields)\s*[:=]\s*\[(?<list>[^\]]{0,2000})\]|mongooseFieldEncryption\s*,\s*\{[^}]{0,500}?fields\s*:\s*\[(?<list>[^\]]{0,2000})\]")] private static partial Regex EncryptedFieldList();
    [GeneratedRegex(@"['""](?<name>[\w.]+)['""]")] private static partial Regex QuotedName();
    [GeneratedRegex(@"(?i)\b(?:bcrypt\w*|argon2\w*|scrypt|pbkdf2\w*|PasswordHasher|password_hash|password_verify|has_secure_password|make_password|check_password|generate_password_hash|check_password_hash|passlib|hashpw|Rfc2898DeriveBytes|BCryptPasswordEncoder|Argon2PasswordEncoder|Pbkdf2PasswordEncoder|SCryptPasswordEncoder|DelegatingPasswordEncoder|database_authenticatable|AbstractBaseUser|AbstractUser|IdentityUser|UserManager)\b|\bHash::make\b")] private static partial Regex PasswordHashing();
    [GeneratedRegex(@"['""]password['""]\s*=>\s*['""]hashed['""]")] private static partial Regex LaravelHashedCast();
}
