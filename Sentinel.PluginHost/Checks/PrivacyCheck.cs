using System.Text.Json;
using System.Text.RegularExpressions;
using Sentinel.Contracts;

namespace Sentinel.PluginHost.Checks;

// Grupo J (privacidade), análise estática do snapshot somente leitura, sem rede e sem executar o alvo.
//
// PRIV-04 — dado pessoal ou segredo registrado em log sem mascaramento aparente. Lê chamadas de log em C#,
//   JavaScript/TypeScript, Python, Java/Scala/Groovy, Kotlin, Go, Ruby e PHP (LogStatementScanner) e classifica os
//   VALORES registrados pelo nome (PersonalDataNames). Achado é Failed com confiança Inferred: o nome sugere o dado,
//   não o prova; valor dentro de função de mascaramento/hash não conta. Sem achado, o estado é Informational
//   (heurística por nome não prova ausência). Testes, exemplos e dependências vendorizadas ficam de fora.
//
// PRIV-06 — dados pessoais e segredos declarados nos contratos OpenAPI. Informational com o mapa de categorias por
//   operação (o que a API coleta), e Failed (Confirmed-by-inspection) quando o contrato manda dado pessoal ou segredo
//   em query string ou caminho, que servidores, proxies, CDNs e históricos de navegador gravam em claro. Links de uso
//   único (verificação, redefinição, convite) com token na URL são prática comum e ficam Low com essa ressalva.
//
// Nenhum valor é lido ou exportado: a evidência traz arquivo, linha, categoria e os nomes (identificadores de código
// ou de campo) que motivaram o achado.
public sealed partial class PrivacyCheck : IIsolatedCheck
{
    private const int MaximumFiles = 20_000;
    private const int MaximumResults = 25;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public async Task<PluginExecutionResult> RunAsync(PluginExecutionRequest request, CancellationToken ct)
    {
        if (request.SourceRoot != "/source" || !Directory.Exists(request.SourceRoot))
            return PluginExecutionResult.Failed(request.ContractVersion, "Snapshot somente leitura indisponível.");
        var checks = new List<PluginCheckResult>();
        var evidence = new List<PluginEvidenceRef>();
        await LogsAsync(request.SourceRoot, checks, evidence, ct);
        await ContractsAsync(request.SourceRoot, checks, evidence, ct);
        var outcome = checks.All(check => check.State == "Inconclusive")
            ? PluginExecutionOutcome.Inconclusive : PluginExecutionOutcome.Succeeded;
        return new(request.ContractVersion, outcome, checks, evidence, []);
    }

    // ---------------- PRIV-04 ----------------

    public sealed record LogFinding(string File, int Line, string Language, string Call, string[] Categories, string[] Names, bool Special);

    public static IReadOnlyList<LogFinding> ScanLogs(string relativePath, string content)
    {
        if (LogStatementScanner.LanguageOf(relativePath) is not { } language) return [];
        var findings = new List<LogFinding>();
        foreach (var call in LogStatementScanner.Find(content, language))
        {
            var matched = new List<(string Name, PersonalDataNames.Classification Class)>();
            foreach (var value in LogStatementScanner.Values(call.Arguments, language))
                if (PersonalDataNames.Classify(value.Member) is { } classification && !matched.Any(item => item.Name == value.Member))
                    matched.Add((value.Member, classification));
            if (matched.Count == 0) continue;
            findings.Add(new(relativePath, call.Line, language.ToString(), Shorten(call.Receiver) + "." + call.Method,
                matched.Select(item => item.Class.Category).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray(),
                matched.Select(item => item.Name.Length > 60 ? item.Name[..60] : item.Name).ToArray(), matched.Any(item => item.Class.Special)));
        }
        return findings;
    }

    private static string Shorten(string receiver)
    {
        var parts = receiver.Split(['.', ':', '-', '>'], StringSplitOptions.RemoveEmptyEntries);
        var last = parts.Length == 0 ? receiver : parts[^1];
        return last.Length > 40 ? last[..40] : last;
    }

    // Testes, exemplos, documentação e fixtures registram dados falsos de propósito.
    public static bool IsNonProductionPath(string relativePath)
    {
        var normalized = "/" + relativePath.Replace('\\', '/').ToLowerInvariant();
        return NonProductionPath().IsMatch(normalized);
    }

    private static async Task LogsAsync(string root, List<PluginCheckResult> checks, List<PluginEvidenceRef> evidence, CancellationToken ct)
    {
        var files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
            .Select(file => (Full: file, Relative: Path.GetRelativePath(root, file).Replace('\\', '/')))
            .Where(file => LogStatementScanner.LanguageOf(file.Relative) is not null && !SourceOpenApiCheck.InSkippedDirectory(file.Relative))
            .OrderBy(file => file.Relative, StringComparer.Ordinal).ToArray();
        var production = files.Where(file => !IsNonProductionPath(file.Relative)).ToArray();
        var findings = new List<LogFinding>();
        var scanned = 0; var skippedLarge = 0;
        foreach (var file in production.Take(MaximumFiles))
        {
            ct.ThrowIfCancellationRequested();
            if (new FileInfo(file.Full).Length > SourceArchivePolicy.MaximumFileBytes) { skippedLarge++; continue; }
            findings.AddRange(ScanLogs(file.Relative, await File.ReadAllTextAsync(file.Full, ct)));
            scanned++;
        }
        var notScanned = Math.Max(0, production.Length - MaximumFiles) + skippedLarge;
        if (production.Length == 0)
        {
            var none = "Nenhum arquivo de código de produção nas linguagens suportadas; registro de dados pessoais em log não avaliado.";
            checks.Add(new("PRIV-04", "Inconclusive", none, "NotAssessed", "Info"));
            evidence.Add(new(none, JsonSerializer.Serialize(new { kind = "privacy-log-findings-v1", scannedFiles = 0, excludedNonProduction = files.Length }, Json)));
            return;
        }
        var ordered = findings.OrderByDescending(item => item.Special).ThenBy(item => item.File, StringComparer.Ordinal).ThenBy(item => item.Line).ToList();
        // Um resultado por arquivo + conjunto de valores registrados: a identidade do achado não muda quando a linha
        // se desloca entre revisões, e chamadas repetidas do mesmo valor no mesmo arquivo viram um achado só.
        var grouped = ordered.GroupBy(item => (item.File, Signature: string.Join(",", item.Names.Order(StringComparer.Ordinal))))
            .OrderByDescending(group => group.Any(item => item.Special)).ThenBy(group => group.Key.File, StringComparer.Ordinal).ThenBy(group => group.Min(item => item.Line)).ToList();
        foreach (var group in grouped.Take(MaximumResults))
        {
            var first = group.First();
            var lines = group.Select(item => item.Line).Distinct().Order().ToArray();
            var where = lines.Length == 1 ? $"{first.File}:{lines[0]}" : $"{first.File} (linhas {string.Join(", ", lines.Take(10))}{(lines.Length > 10 ? $" e mais {lines.Length - 10}" : "")})";
            checks.Add(new("PRIV-04", "Failed",
                $"{where} registra em log {string.Join(", ", first.Names)} ({string.Join(", ", first.Categories)}) via {first.Call}, sem mascaramento aparente. Inferido pelo nome do valor; confirme e mascare, remova ou registre só um identificador opaco.",
                "Inferred", group.Any(item => item.Special) ? "Medium" : "Low", Clip(first.File, 768), Clip($"LOG-PII:{group.Key.Signature}", 128)));
        }
        if (grouped.Count > MaximumResults)
            checks.Add(new("PRIV-04", "Failed", $"Mais {grouped.Count - MaximumResults} grupo(s) de chamadas de log com dado pessoal ou segredo; lista na evidência.", "Inferred", "Low"));
        if (ordered.Count == 0)
            checks.Add(new("PRIV-04", "Informational",
                $"Nenhuma chamada de log com dado pessoal ou segredo identificável pelo nome em {scanned} arquivo(s) de código de produção. Heurística por nome: não prova ausência (valor com nome neutro, log por interpolação dinâmica ou por biblioteca não reconhecida passam despercebidos).",
                "Inferred", "Info"));
        var take = 200;
        string Describe() => JsonSerializer.Serialize(new
        {
            kind = "privacy-log-findings-v1", scannedFiles = scanned, notScannedFiles = notScanned, excludedNonProduction = files.Length - production.Length,
            findingCount = ordered.Count, groups = grouped.Count, reportedAsResults = Math.Min(grouped.Count, MaximumResults),
            byCategory = ordered.SelectMany(item => item.Categories).GroupBy(category => category).OrderBy(group => group.Key, StringComparer.Ordinal).ToDictionary(group => group.Key, group => group.Count()),
            findings = ordered.Take(take), truncated = ordered.Count > take || notScanned > 0,
            limitations = new[]
            {
                "Classificação pelo NOME do valor registrado (identificador de código), nunca pelo conteúdo; dado com nome neutro não é detectado e nome sugestivo pode não conter dado pessoal.",
                "Loggers reconhecidos: receptor com a palavra log/logger/logging/audit (e slog, zap, logrus...) ou console/Console/Debug/Trace/System.out/System.err, mais error_log do PHP; print/puts/fmt.Print* não são avaliados.",
                "Testes, exemplos, documentação, fixtures e dependências vendorizadas ficam fora. Valor dentro de função de mascaramento/hash/redação não conta.",
            },
        }, Json);
        var details = Describe();
        while (details.Length > 14_000 && take > 0) { take = take > 20 ? take / 2 : take - 5; if (take < 0) take = 0; details = Describe(); }
        evidence.Add(new($"PRIV-04: {ordered.Count} chamada(s) de log com dado pessoal ou segredo identificável pelo nome em {scanned} arquivo(s).", details));
    }

    private static string Clip(string text, int maximum) => text.Length <= maximum ? text : text[..maximum];

    // ---------------- PRIV-06 ----------------

    public sealed record ContractItem(string Method, string Path, string Location, string Name, string Category, bool Special);

    public static IReadOnlyList<ContractItem> Classify(IEnumerable<ApiOperationDetail> operations)
    {
        var items = new List<ContractItem>();
        foreach (var operation in operations)
        {
            foreach (var parameter in operation.Parameters)
                if (ClassifyField(parameter.Name, parameter.Format) is { } classification)
                    items.Add(new(operation.Method, operation.Path, parameter.In, parameter.Name, classification.Category, classification.Special));
            foreach (var field in operation.Body?.Fields ?? [])
                if (!field.ReadOnly && ClassifyField(field.Name, field.Format) is { } classification)
                    items.Add(new(operation.Method, operation.Path, "body", field.Name, classification.Category, classification.Special));
        }
        return items;
    }

    // O formato declarado reforça o nome: format email/password/date com nome de nascimento.
    private static PersonalDataNames.Classification? ClassifyField(string name, string? format)
    {
        var leaf = name.Split('.', '[', ']').LastOrDefault(part => part.Length > 0) ?? name;
        if (string.Equals(format, "email", StringComparison.OrdinalIgnoreCase) || string.Equals(format, "idn-email", StringComparison.OrdinalIgnoreCase)) return new("contact", false);
        if (string.Equals(format, "password", StringComparison.OrdinalIgnoreCase)) return new("credential", true);
        return PersonalDataNames.Classify(leaf);
    }

    public static bool IsOneTimeLink(string path) => OneTimeLink().IsMatch(path);

    private static async Task ContractsAsync(string root, List<PluginCheckResult> checks, List<PluginEvidenceRef> evidence, CancellationToken ct)
    {
        var (inputs, candidateCount) = await SourceOpenApiCheck.ReadInputsAsync(root, ct);
        var operations = SourceOpenApiCheck.LoadAll(inputs, out var total, ct);
        if (operations.Count == 0)
        {
            var none = "Nenhuma operação OpenAPI/Swagger reconhecida no snapshot; mapa de dados pessoais declarados não avaliado.";
            checks.Add(new("PRIV-06", "Inconclusive", none, "NotAssessed", "Info"));
            evidence.Add(new(none, JsonSerializer.Serialize(new { kind = "privacy-contract-map-v1", operations = 0 }, Json)));
            return;
        }
        var items = Classify(operations);
        var inUrl = items.Where(item => item.Location is "query" or "path").ToList();
        var urlFindings = inUrl.GroupBy(item => (item.Method, item.Path, item.Location, item.Name)).Select(group => group.First())
            .OrderByDescending(item => item.Special && !(item.Category == "credential" && IsOneTimeLink(item.Path))).ThenBy(item => item.Path, StringComparer.Ordinal).ToList();
        foreach (var item in urlFindings.Take(MaximumResults))
        {
            var oneTime = item.Category == "credential" && IsOneTimeLink(item.Path);
            var severity = oneTime ? "Low" : item.Special ? "Medium" : "Low";
            var where = item.Location == "query" ? "na query string" : "no caminho";
            var note = oneTime ? " Link de uso único (verificação/redefinição/convite): aceitável só se o token for de uso único e expirar rápido; prefira enviá-lo no corpo." : "";
            checks.Add(new("PRIV-06", "Failed",
                $"{item.Method} {item.Path} declara \"{item.Name}\" ({item.Category}) {where}: URLs ficam em logs de servidor, proxy e CDN, cabeçalho Referer e histórico do navegador. Envie no corpo de uma requisição POST ou em cabeçalho.{note}",
                "Confirmed-by-inspection", severity, Clip($"{item.Method} {item.Path}", 768), Clip($"URL-PII:{item.Location}:{item.Name}", 128)));
        }
        if (urlFindings.Count > MaximumResults)
            checks.Add(new("PRIV-06", "Failed", $"Mais {urlFindings.Count - MaximumResults} parâmetro(s) de URL com dado pessoal ou segredo; lista na evidência.", "Confirmed-by-inspection", "Low"));
        var collecting = items.Select(item => (item.Method, item.Path)).Distinct().Count();
        var categories = items.GroupBy(item => item.Category).OrderBy(group => group.Key, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => new { fields = group.Select(item => item.Name).Distinct(StringComparer.Ordinal).Count(), operations = group.Select(item => (item.Method, item.Path)).Distinct().Count() });
        var truncated = operations.Count < total || inputs.Count < candidateCount;
        checks.Add(new("PRIV-06", "Informational",
            $"Contratos: {collecting} de {operations.Count} operação(ões) recebem dado pessoal ou segredo identificável pelo nome{(categories.Count == 0 ? "" : $" ({string.Join(", ", categories.Keys)})")}; {urlFindings.Count} parâmetro(s) em URL. Mapa por nome de campo, não por conteúdo; não é avaliação de conformidade legal.",
            "Confirmed-by-inspection", "Info"));
        var take = 150;
        string Describe() => JsonSerializer.Serialize(new
        {
            kind = "privacy-contract-map-v1", operations = operations.Count, declaredOperations = total, contracts = inputs.Count, contractCandidates = candidateCount,
            collectingOperations = collecting, categories, inUrl = urlFindings.Count,
            urlParameters = urlFindings.Take(take).Select(item => new { item.Method, item.Path, item.Location, item.Name, item.Category, oneTimeLink = item.Category == "credential" && IsOneTimeLink(item.Path) }),
            map = items.GroupBy(item => (item.Method, item.Path)).Take(take).Select(group => new
            {
                method = group.Key.Method, path = group.Key.Path,
                fields = group.Select(item => new { item.Location, item.Name, item.Category }).Distinct(),
            }),
            mapTruncated = collecting > take, truncated,
            limitations = new[]
            {
                "Classificação pelo nome do parâmetro/campo (e formato email/password declarado); respostas não são mapeadas (o contrato exportado traz só os códigos de status).",
                "Mostra o que o contrato declara coletar; base legal, consentimento, retenção e minimização dependem do processo e não são inferidos.",
            },
        }, Json);
        var details = Describe();
        while (details.Length > 14_000 && take > 0) { take /= 2; details = Describe(); }
        evidence.Add(new($"PRIV-06: {collecting} operação(ões) com dado pessoal declarado; {urlFindings.Count} em URL.", details));
    }

    [GeneratedRegex(@"/(?:tests?|specs?|__tests__|__mocks__|testdata|test-data|fixtures?|examples?|samples?|docs?|e2e|cypress|playwright|mocks?|stubs?|benchmarks?)/|(?:[._-](?:test|spec)s?|tests)\.[a-z]+\z|/test_[^/]*\.py\z", RegexOptions.CultureInvariant)] private static partial Regex NonProductionPath();
    [GeneratedRegex(@"(?i)(?:verify|verification|confirm|confirmation|activate|activation|reset|recover|invite|invitation|unsubscribe|magic|onboard)", RegexOptions.CultureInvariant)] private static partial Regex OneTimeLink();
}
