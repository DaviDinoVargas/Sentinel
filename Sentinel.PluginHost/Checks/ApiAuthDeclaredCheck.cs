using System.Text.Json;
using System.Text.RegularExpressions;
using Sentinel.Contracts;

namespace Sentinel.PluginHost.Checks;

// API-AUTHZ-08 (complemento estático de API-AUTHZ-01, "todo endpoint declara autorização"):
// reusa o carregador OpenAPI v2 (OpenAPI 3.x e Swagger 2, JSON/YAML, $ref locais) sobre o snapshot
// somente leitura e aponta operações que ALTERAM dados (POST/PUT/PATCH/DELETE) sem requisito de
// segurança declarado. Sem rede. Avalia TODAS as operações exportáveis (até 10.000), não um recorte.
// V60: GET/HEAD cujo caminho NOMEIA uma ação que muda estado (createdb, reset, purge, seed, delete, run...;
// ver StateChangingRoutes) e não declara segurança também é exposição: a ação fica ao alcance de qualquer
// cliente, e por um método que caches, pré-carregamento, crawlers e links disparam sem intenção. Inferido
// pelo NOME (Inferred), não pelo comportamento.
public sealed class ApiAuthDeclaredCheck : IIsolatedCheck
{
    private const string ControlId = "API-AUTHZ-08";
    private static readonly string[] Mutating = ["POST", "PUT", "PATCH", "DELETE"];
    private static readonly string[] Undeclared = ["Unspecified", "AnonymousDeclared", "AnonymousAlternative", "Unknown"];
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    // Operações públicas por função: autenticar, cadastrar-se, renovar sessão ou recuperar a senha não podem
    // exigir credencial prévia. Só POST, e só quando o ÚLTIMO segmento literal do caminho nomeia a função
    // (/users/v1/login, /auth/token, /password/forgot); PUT/PATCH/DELETE e trocas de senha autenticadas
    // (/users/{id}/password) continuam avaliados.
    private static readonly Regex PublicByFunction = new(
        @"\A(?:log-?in|sign-?in|log-?on|authenticate|auth|token|oauth2?|register|registration|sign-?up|refresh|refresh-?token|forgot|forgot-?password|reset-?password|recover-?password|password-?reset|password-?recovery|verify-?email|confirm-?email)\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static bool IsPublicByFunction(string method, string path)
    {
        if (method != "POST") return false;
        var literal = path.Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault(segment => !segment.StartsWith('{'));
        var last = path.Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault();
        return literal is not null && literal == last && PublicByFunction.IsMatch(literal);
    }

    public async Task<PluginExecutionResult> RunAsync(PluginExecutionRequest request, CancellationToken ct)
    {
        if (request.SourceRoot != "/source" || !Directory.Exists("/source"))
            return PluginExecutionResult.Failed(request.ContractVersion, "Snapshot somente leitura indisponível.");
        var (inputs, candidateCount) = await SourceOpenApiCheck.ReadInputsAsync("/source", ct);
        var operations = SourceOpenApiCheck.LoadAll(inputs, out var total, ct);
        if (operations.Count == 0)
        {
            var none = "Nenhuma operação OpenAPI/Swagger reconhecida no snapshot; nada a avaliar.";
            return new(request.ContractVersion, PluginExecutionOutcome.Inconclusive,
                [new PluginCheckResult(ControlId, "Inconclusive", none, "NotAssessed", "Info")], [new PluginEvidenceRef(none, "no-openapi-operations")], []);
        }

        var truncated = operations.Count < total || inputs.Count < candidateCount;
        var publicByFunction = operations.Where(o => Mutating.Contains(o.Method) && Undeclared.Contains(o.Security) && IsPublicByFunction(o.Method, o.Path)).ToArray();
        var exposed = operations.Where(o => Mutating.Contains(o.Method) && Undeclared.Contains(o.Security) && !IsPublicByFunction(o.Method, o.Path)).ToArray();
        var mutating = operations.Count(o => Mutating.Contains(o.Method));
        var actionReads = operations.Where(o => o.Method is "GET" or "HEAD" && Undeclared.Contains(o.Security) && StateChangingRoutes.IsStateChanging(o.Path)).ToArray();
        var checks = new List<PluginCheckResult>();
        foreach (var operation in actionReads.Take(20))
        {
            var rule = $"{operation.Method}-ACTION:{operation.Path}";
            checks.Add(new PluginCheckResult(ControlId, "Failed",
                $"{operation.Method} {operation.Path} nomeia uma ação que muda estado (\"{StateChangingRoutes.ActionWord(operation.Path)}\") e não declara requisito de segurança ({operation.Security}): qualquer cliente — e qualquer cache, crawler ou link — a dispara. Use método não seguro (POST/DELETE) com autorização.",
                "Inferred", "Medium", operation.Path, rule[..Math.Min(128, rule.Length)]));
        }
        if (exposed.Length > 0)
        {
            // Um achado por operação (até 30), com triagem própria; o restante entra na evidência.
            foreach (var operation in exposed.Take(30))
                checks.Add(new PluginCheckResult(ControlId, "Failed", $"{operation.Method} {operation.Path} altera dados sem requisito de segurança declarado ({operation.Security}).",
                    "Confirmed-by-inspection", "Medium", operation.Path, $"{operation.Method}:{operation.Path}"[..Math.Min(128, operation.Method.Length + 1 + operation.Path.Length)]));
            if (exposed.Length > 30)
                checks.Add(new PluginCheckResult(ControlId, "Failed", $"Mais {exposed.Length - 30} operação(ões) mutável(is) sem segurança declarada; lista completa na evidência.", "Confirmed-by-inspection", "Medium"));
        }
        else if (actionReads.Length > 0) { }
        else if (truncated)
            checks.Add(new PluginCheckResult(ControlId, "Inconclusive", $"Nenhuma operação mutável sem segurança entre as {operations.Count} avaliadas, mas o inventário foi truncado ({total} declaradas ou arquivos não lidos); resultado parcial.", "NotAssessed", "Info"));
        else
            checks.Add(new PluginCheckResult(ControlId, "Passed", $"Todas as {mutating - publicByFunction.Length} operação(ões) mutáveis fora de login/cadastro/recuperação declaram requisito de segurança ({operations.Count} operações no total; {publicByFunction.Length} pública(s) por função).", "Confirmed-by-inspection", "Info"));

        var evidence = JsonSerializer.Serialize(new
        {
            kind = "api-auth-declared-v1", operations = operations.Count, mutating, declaredTotal = total,
            mutatingWithoutSecurity = exposed.Take(100).Select(o => new { method = o.Method, path = o.Path, security = o.Security }),
            exposedTotal = exposed.Length, truncated,
            stateChangingReadsWithoutSecurity = actionReads.Take(50).Select(o => new { method = o.Method, path = o.Path, action = StateChangingRoutes.ActionWord(o.Path), security = o.Security }),
            publicByFunction = publicByFunction.Take(50).Select(o => new { method = o.Method, path = o.Path }),
            limitation = "Contrato OpenAPI/Swagger declarado no código; não verifica o comportamento do alvo nem se a exigência declarada é aplicada. Operações de leitura sem segurança não reprovam (podem ser públicas por desenho) — exceto GET/HEAD cujo caminho nomeia uma ação que muda estado (inferência pelo nome), nem POST cujo último segmento nomeia login, cadastro, renovação de sessão ou recuperação de senha (públicas por função; a avaliação delas é AUTH-*).",
        }, Json);
        return new(request.ContractVersion, PluginExecutionOutcome.Succeeded, checks, [new PluginEvidenceRef(checks[0].Summary, evidence)], []);
    }
}
