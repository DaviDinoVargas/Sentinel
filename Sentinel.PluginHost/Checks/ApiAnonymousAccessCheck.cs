using System.Text.Json;
using System.Text.RegularExpressions;
using Sentinel.Contracts;

namespace Sentinel.PluginHost.Checks;

// API-AUTHZ-01 (parcial): usa o inventário OpenAPI já extraído do código (SRC-API-01),
// entregue pelo host em OpenApiInventoryJson, e verifica se operações GET que DECLARAM
// segurança respondem 2xx a uma requisição anônima. Só GET, sem parâmetros de caminho,
// até 8 operações, sempre pelo gateway (escopo e orçamento reavaliados por requisição;
// caminho fora do escopo autorizado é recusado e conta como não avaliado).
//
// API-DATA-01 (V59, exposição de credenciais a anônimo — OWASP API3): nas mesmas leituras e em até 16
// GET sem parâmetro de caminho do contrato (declarem segurança ou não), procura no corpo JSON campos cujo
// NOME é de credencial (password, passwd, secret, api_key, private_key, access/refresh token...) com valor
// escalar não vazio. Só nomes de campo e contagens saem; valores nunca. Caminhos com cara de ação
// (reset, delete, logout, createdb, seed...) não são chamados: GET deveria ser seguro, mas nem todo alvo é.
public sealed class ApiAnonymousAccessCheck : IIsolatedCheck
{
    private const string ControlId = "API-AUTHZ-01";
    private const string DataControlId = "API-DATA-01";
    private const int MaxProbes = 8;
    private const int MaxDataProbes = 16;
    private static readonly Regex ActionSegment = new(@"(?:^|/)(?:[^/]*(?:reset|delete|remove|drop|purge|truncate|logout|signout|createdb|initdb|seed|shutdown|restart|clear|wipe)[^/]*)(?:/|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly HashSet<string> CredentialFields = new(StringComparer.Ordinal)
    {
        "password", "passwd", "pwd", "pass", "passwordhash", "hashedpassword", "passwordsalt", "secret", "clientsecret", "secretkey",
        "apikey", "apisecret", "privatekey", "accesstoken", "refreshtoken", "authtoken", "sessiontoken", "otpsecret", "totpsecret", "mfasecret",
    };

    public async Task<PluginExecutionResult> RunAsync(PluginExecutionRequest request, CancellationToken ct)
    {
        var target = new Uri(request.TargetUri);
        if (!request.Action.Equals("lab-active", StringComparison.OrdinalIgnoreCase) || !ScopedHttp.IsLoopback(target))
            return PluginExecutionResult.Failed(request.ContractVersion, "Perfil de laboratório não autorizado.");

        var declared = new List<string>();
        var readable = new List<string>();
        if (!string.IsNullOrWhiteSpace(request.OpenApiInventoryJson))
        {
            try
            {
                using var json = JsonDocument.Parse(request.OpenApiInventoryJson);
                if (json.RootElement.TryGetProperty("operations", out var operations) && operations.ValueKind == JsonValueKind.Array)
                    foreach (var operation in operations.EnumerateArray())
                    {
                        if (operation.GetProperty("method").GetString() != "GET") continue;
                        var path = operation.GetProperty("path").GetString();
                        if (path is null || path.Contains('{') || !SourceOpenApiCheck.SafePath(path) || ActionSegment.IsMatch(path)) continue;
                        if (operation.GetProperty("security").GetString() == "RequirementDeclared" && !declared.Contains(path)) declared.Add(path);
                        if (!readable.Contains(path)) readable.Add(path);
                    }
            }
            catch (Exception exception) when (exception is JsonException or KeyNotFoundException or InvalidOperationException) { declared.Clear(); readable.Clear(); }
        }
        if (readable.Count == 0)
        {
            var none = "Sem inventário OpenAPI do projeto com operação GET sem parâmetro de caminho; nada a verificar.";
            return new(request.ContractVersion, PluginExecutionOutcome.Inconclusive,
                [new PluginCheckResult(ControlId, "Inconclusive", none, "NotAssessed", "Info"), new PluginCheckResult(DataControlId, "Inconclusive", none, "NotAssessed", "Info")],
                [new PluginEvidenceRef(none, "no-openapi-operations")], []);
        }

        using var client = ScopedHttp.CreateLabClient(target);
        // Declaradas primeiro (até 8, como antes), depois as demais, até 16 leituras no total.
        var probes = declared.Take(MaxProbes).Concat(readable.Where(p => !declared.Contains(p))).Take(MaxDataProbes).ToList();
        var rows = new List<(string Path, int Status, bool Declared, string[] Fields, bool Json)>();
        foreach (var path in probes)
        {
            ct.ThrowIfCancellationRequested();
            var uri = new Uri(target.GetLeftPart(UriPartial.Authority) + path);
            try
            {
                using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
                var status = (int)response.StatusCode;
                string[] fields = []; var json = false;
                if (status is >= 200 and < 300)
                {
                    var body = await ScopedHttp.ReadPrefixAsync(response, ct);
                    (fields, json) = CredentialFieldsIn(body);
                }
                rows.Add((path, status, declared.Contains(path), fields, json));
            }
            catch (HttpRequestException) { rows.Add((path, -1, declared.Contains(path), [], false)); }
        }

        var checks = new List<PluginCheckResult>();
        // API-AUTHZ-01: só as operações que declaram segurança.
        var authz = rows.Where(r => r.Declared).ToArray();
        if (authz.Length == 0)
            checks.Add(new(ControlId, "Inconclusive", "Sem operação GET que declare segurança e não use parâmetro de caminho; nada a verificar para API-AUTHZ-01.", "NotAssessed", "Info"));
        else
        {
            var open = authz.Where(r => r.Status is >= 200 and < 300).ToArray();
            var refused = authz.Count(r => r.Status is 401 or 403);
            var state = open.Length > 0 ? "Failed" : refused == authz.Length ? "Passed" : "Inconclusive";
            var summary = state switch
            {
                "Failed" => $"{open.Length}/{authz.Length} operação(ões) GET que declaram segurança responderam 2xx sem credencial: {string.Join(", ", open.Select(r => r.Path))}.",
                "Passed" => $"{authz.Length}/{authz.Length} operação(ões) GET que declaram segurança recusaram o acesso anônimo (401/403). Cobre só GET sem parâmetro de caminho.",
                _ => $"{refused}/{authz.Length} operação(ões) recusaram o acesso anônimo; as demais não foram avaliadas (fora do escopo, 404 ou erro de transporte).",
            };
            checks.Add(new(ControlId, state, summary, state == "Inconclusive" ? "NotAssessed" : "Reproduced", state == "Failed" ? "High" : "Info"));
        }

        // API-DATA-01: um achado por caminho que expõe campo de credencial a anônimo.
        var exposed = rows.Where(r => r.Fields.Length > 0).ToArray();
        foreach (var row in exposed)
            checks.Add(new(DataControlId, "Failed",
                $"GET {row.Path} sem credencial devolveu {row.Fields.Length} campo(s) com nome de credencial preenchido(s) ({string.Join(", ", row.Fields.Take(6))}). Exposição de dado sensível a anônimo; valores não exportados.",
                "Reproduced", "High", row.Path, $"anon-credential-field:{row.Path}"[..Math.Min(128, 22 + row.Path.Length)]));
        if (exposed.Length == 0)
        {
            var inspected = rows.Count(r => r.Json);
            checks.Add(inspected > 0
                ? new(DataControlId, "Passed", $"{inspected} resposta(s) JSON anônima(s) 2xx de {rows.Count} GET do contrato sem campo de credencial preenchido. Vale para estes caminhos e este recorte do corpo.", "Reproduced", "Info")
                : new(DataControlId, "Inconclusive", "Nenhuma resposta JSON anônima 2xx entre os GET do contrato; nada a inspecionar.", "NotAssessed", "Info"));
        }

        var evidence = JsonSerializer.Serialize(new
        {
            kind = "api-anonymous-access-v2",
            probed = rows.Select(r => new { path = r.Path, status = r.Status, declaresSecurity = r.Declared, json = r.Json, credentialFields = r.Fields }),
            limitation = "Só GET sem parâmetro de caminho do contrato: até 8 que declaram segurança (API-AUTHZ-01) e até 16 no total para API-DATA-01; caminhos com nome de ação destrutiva não são chamados. Segurança declarada no OpenAPI do código, não autenticação verificada. API-DATA-01 reconhece campos pelo nome (lista fixa de credenciais), em JSON até 8 níveis no prefixo lido; não vê dados pessoais nem credenciais com nome genérico.",
        });
        return new(request.ContractVersion, PluginExecutionOutcome.Succeeded, checks, [new PluginEvidenceRef(checks[0].Summary, evidence)], []);
    }

    // Nomes (normalizados) de campos de credencial com valor escalar não vazio, em qualquer nível até 8.
    public static (string[] Fields, bool Json) CredentialFieldsIn(string body)
    {
        JsonDocument document;
        try { document = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 64 }); }
        catch (JsonException) { return ([], false); }
        using (document)
        {
            var found = new SortedSet<string>(StringComparer.Ordinal);
            void Walk(JsonElement node, int depth)
            {
                if (depth > 8) return;
                if (node.ValueKind == JsonValueKind.Array) { foreach (var item in node.EnumerateArray().Take(200)) Walk(item, depth + 1); return; }
                if (node.ValueKind != JsonValueKind.Object) return;
                foreach (var property in node.EnumerateObject())
                {
                    var name = new string(property.Name.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();
                    var filled = property.Value.ValueKind switch
                    {
                        JsonValueKind.String => !string.IsNullOrWhiteSpace(property.Value.GetString()) && property.Value.GetString() is not ("***" or "*****" or "[redacted]" or "redacted"),
                        JsonValueKind.Number => true,
                        _ => false,
                    };
                    if (filled && CredentialFields.Contains(name)) found.Add(name);
                    else Walk(property.Value, depth + 1);
                }
            }
            Walk(document.RootElement, 0);
            return (found.ToArray(), true);
        }
    }
}
