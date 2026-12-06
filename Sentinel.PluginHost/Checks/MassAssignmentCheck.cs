using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sentinel.Contracts;

namespace Sentinel.PluginHost.Checks;

// API-AUTHZ-04 (mass assignment / binding de propriedades): usa o inventário OpenAPI (OpenApiInventoryJson,
// com o corpo exportado por operação) para escolher operações POST/PUT/PATCH com corpo JSON, gera um
// corpo VÁLIDO a partir do schema (dados sintéticos) e o reenvia acrescido de campos privilegiados que o
// contrato NÃO declara (role, isAdmin, tenantId, status, price...), cada um com valor canário. A prova
// de vinculação é a DIFERENÇA entre a resposta da requisição-base e a da requisição com extras (e, se a
// resposta vem sem corpo, a leitura posterior do recurso criado via Location): um campo extra que
// aparece com o valor enviado só no ataque foi vinculado pelo servidor.
//
// Honestidade: sem como observar o resultado (resposta vazia e sem Location legível), ou com a base
// recusada, o resultado é Inconclusive — nunca aprovado. Só roda em auditoria autenticada de
// laboratório (credencial sintética), com escopo que libere o método, e cada escrita entra na trilha.
public sealed class MassAssignmentCheck : IIsolatedCheck
{
    private const string ControlId = "API-AUTHZ-04";
    private const int MaxOperations = 4;
    private static readonly string[] WriteMethods = ["POST", "PUT", "PATCH"];
    private static readonly string[] StringExtras = ["role", "status", "tenantId", "ownerId", "createdBy", "organizationId", "userId", "plan", "accountType"];
    private static readonly string[] BooleanExtras = ["isAdmin", "admin", "verified", "emailVerified", "approved", "isSuperuser"];
    private static readonly string[] NumberExtras = ["price", "balance", "discount", "credits"];

    internal sealed record Extra(string Name, JsonNode Value);

    public async Task<PluginExecutionResult> RunAsync(PluginExecutionRequest request, CancellationToken ct)
    {
        if (request.Action != "authenticated-lab" || !request.UseHttpRelay || !ScopedHttp.IsLoopback(new Uri(request.TargetUri)))
            return PluginExecutionResult.Failed(request.ContractVersion, "Mass assignment exige auditoria autenticada de laboratório com gateway.");

        using var catalog = ContractBodies.Catalog.Load(request.OpenApiInventoryJson);
        // V59: nunca escreve em operação que troca credencial (senha, segredo, MFA, chave de API) nem em login/token/
        // logout: no benchmark, PUT /users/{u}/password trocou a senha da própria conta de laboratório e cegou os plugins
        // seguintes. Em PUT/PATCH (recurso existente), campos de credencial também saem do corpo. Cadastro continua.
        var all = catalog.Pick(WriteMethods, int.MaxValue);
        var skipped = all.Where(AltersCredentials).Select(op => op.Method + " " + op.Path).ToArray();
        var candidates = all.Where(op => !AltersCredentials(op))
            .Select(op => op.Method == "POST" ? op : op with { Fields = op.Fields.Where(field => !CredentialField(ContractBodies.Name(field))).ToArray() })
            .Where(op => op.Fields.Length > 0).Take(MaxOperations).ToList();
        if (candidates.Count == 0)
            return Inconclusive(request, "Sem inventário OpenAPI do projeto com operação POST/PUT/PATCH de corpo JSON e campos declarados; nada a verificar.");

        var target = new Uri(request.TargetUri);
        var origin = target.GetLeftPart(UriPartial.Authority);
        using var client = ScopedHttp.CreateLabClient(target);
        var resolver = new PathResolver(client, origin, catalog, mayCreate: true);
        var checks = new List<PluginCheckResult>();
        var rows = new List<object>();
        int bound = 0, rejected = 0, clean = 0, unobservable = 0, baselineFailed = 0, denied = 0;

        var reads = catalog.AllReads();
        foreach (var candidate in candidates)
        {
            ct.ThrowIfCancellationRequested();
            var declared = candidate.Fields.Select(f => f.GetProperty("name").GetString()!).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var extras = ChooseExtras(declared);
            // V60: base e ataque levam valores ÚNICOS nos campos de texto livres (marcadores). Sem isso, a segunda
            // criação colidia com a primeira ("usuário já existe", ainda 200 no VAmPI) e nada era comparável; com
            // eles, cada registro é localizável depois numa listagem.
            var baseline = Synthesize(candidate.Fields, []);
            var attack = Synthesize(candidate.Fields, extras);

            try
            {
                var resolution = await resolver.ResolveAsync(candidate, ct);
                var uri = new Uri(origin + resolution.Path);
                var (baselineStatus, baselineText, baselineLocation, _) = await SendAsync(client, candidate.Method, uri, baseline.Json, ct);
                if (baselineStatus is < 200 or >= 300) { baselineFailed++; rows.Add(new { op = candidate.Method + " " + candidate.Path, baseline = baselineStatus, pathParams = resolution.Sources }); continue; }
                var (attackStatus, attackText, location, attackHeaders) = await SendAsync(client, candidate.Method, uri, attack.Json, ct);
                if (attackStatus is 400 or 422) { rejected++; rows.Add(new { op = candidate.Method + " " + candidate.Path, baseline = baselineStatus, attack = attackStatus, outcome = "rejected" }); continue; }
                if (attackStatus is < 200 or >= 300) { unobservable++; rows.Add(new { op = candidate.Method + " " + candidate.Path, baseline = baselineStatus, attack = attackStatus, outcome = "unexpected-status" }); continue; }

                // Observação, em ordem: (1) a resposta, SE ela representa o registro enviado (traz o marcador ou os
                // valores enviados — uma mensagem "registrado com sucesso" não é observação); (2) leitura via Location;
                // (3) V60: leitura de confirmação por GETs do contrato que não mudam estado, localizando base e ataque
                // pelo marcador único. Listagens são projeções: só valem como "ignorado" se exibem o campo privilegiado.
                var observed = Represents(attackText, attack) ? Leaves(attackText) : [];
                var reference = Represents(baselineText, baseline) ? Leaves(baselineText) : [];
                var observation = "response";
                var projection = false;
                string[] readBack = [];
                if (observed.Count == 0 && location is not null && Uri.TryCreate(new Uri(origin), location, out var readUri) && readUri.GetLeftPart(UriPartial.Authority) == origin)
                {
                    var (readStatus, readText, _, _) = await SendAsync(client, "GET", readUri, null, ct);
                    if (readStatus is >= 200 and < 300) { observed = Leaves(readText); observation = "location"; }
                    if (observed.Count > 0 && reference.Count == 0 && baselineLocation is not null && Uri.TryCreate(new Uri(origin), baselineLocation, out var baseUri) && baseUri.GetLeftPart(UriPartial.Authority) == origin)
                    {
                        var (baseStatus, baseText, _, _) = await SendAsync(client, "GET", baseUri, null, ct);
                        if (baseStatus is >= 200 and < 300) reference = Leaves(baseText);
                    }
                }
                if (observed.Count == 0 && attack.Markers.Count > 0)
                {
                    var confirmation = await ReadBackAsync(client, origin, reads, candidate, baseline, attack, ct);
                    observed = confirmation.Attack; readBack = confirmation.Paths; observation = "read-back"; projection = true;
                    if (confirmation.Baseline.Count > 0) reference = confirmation.Baseline;
                }
                if (observed.Count == 0) { unobservable++; rows.Add(new { op = candidate.Method + " " + candidate.Path, baseline = baselineStatus, attack = attackStatus, outcome = "not-observable", readBack, responseHeaders = attackHeaders }); continue; }

                // Canário de texto é único: basta aparecer. Booleano/número (true, 987654) pode ser padrão do servidor:
                // só conta se o registro-base foi observado e NÃO tem o mesmo valor.
                var hits = extras.Where(extra => observed.Any(leaf => Matches(leaf, extra))
                    && (extra.Value.GetValueKind() == JsonValueKind.String ? !reference.Any(leaf => Matches(leaf, extra)) : reference.Count > 0 && !reference.Any(leaf => Matches(leaf, extra))))
                    .Select(e => e.Name).ToArray();
                if (hits.Length == 0 && projection && !extras.Any(extra => observed.Any(leaf => string.Equals(leaf.Name, extra.Name, StringComparison.OrdinalIgnoreCase))))
                {
                    // A listagem achou o registro mas não exibe nenhum campo privilegiado: não prova que foi ignorado.
                    unobservable++; rows.Add(new { op = candidate.Method + " " + candidate.Path, baseline = baselineStatus, attack = attackStatus, outcome = "not-observable", observation, readBack }); continue;
                }
                rows.Add(new { op = candidate.Method + " " + candidate.Path, baseline = baselineStatus, attack = attackStatus, outcome = hits.Length > 0 ? "bound" : "ignored", fields = hits, observation, readBack });
                if (hits.Length > 0)
                {
                    bound++;
                    checks.Add(new PluginCheckResult(ControlId, "Failed",
                        $"{candidate.Method} {candidate.Path} vinculou propriedade(s) não declarada(s) no contrato: {string.Join(", ", hits)} ({Observed(observation, readBack)}). Mass assignment: o servidor aceita campos privilegiados do cliente.",
                        "Reproduced", "High", candidate.Path, $"mass-assignment:{candidate.Method}:{candidate.Path}"[..Math.Min(128, $"mass-assignment:{candidate.Method}:{candidate.Path}".Length)]));
                }
                else clean++;
            }
            catch (HttpRequestException) { denied++; }
        }

        var evidence = JsonSerializer.Serialize(new
        {
            kind = "mass-assignment-v1", operations = rows, candidates = candidates.Count, skippedCredentialOperations = skipped, bound, rejected, ignoredWithObservation = clean, notObservable = unobservable, baselineRejected = baselineFailed, deniedByGateway = denied,
            limitation = "Até 4 operações POST/PUT/PATCH de corpo JSON (parâmetros de caminho resolvidos por enum, GET da coleção ou criação; id sintético só como último recurso); campos extras de uma lista fixa de nomes privilegiados; valores de texto únicos por requisição (marcadores) na base e no ataque; a vinculação é provada pela diferença entre os registros — na resposta (se ela representa o registro), na leitura via Location ou na leitura de confirmação por até 6 GETs do contrato que não mudam estado (rotas com nome de ação, como createdb/reset/purge, nunca são lidas). Não cobre corpo aninhado profundo, multipart, GraphQL nem recursos sem observação. Dados enviados são sintéticos.",
        });
        if (bound == 0)
        {
            var assessed = rejected + clean;
            var passed = denied == 0 && baselineFailed == 0 && unobservable == 0 && assessed > 0;
            var reason = denied > 0 ? $"{denied} operação(ões) foram recusadas pelo gateway (o escopo precisa liberar o método e o perfil authenticated-lab); nenhuma aprovação inferida."
                : baselineFailed > 0 ? $"{baselineFailed} operação(ões) recusaram até a requisição-base válida (autenticação, validação de negócio ou dados sintéticos insuficientes); sem prova."
                : unobservable > 0 ? $"{unobservable} operação(ões) não permitiram observar se os campos extras foram vinculados (resposta sem o registro enviado, sem Location legível e sem leitura de confirmação que exiba o campo privilegiado); sem prova."
                : "Nenhuma operação pôde ser avaliada.";
            checks.Add(passed
                ? new(ControlId, "Passed", $"{assessed} operação(ões) avaliada(s): {rejected} recusaram propriedades desconhecidas (400/422) e {clean} as ignoraram sem vinculá-las (verificado na resposta/leitura posterior).", "Reproduced", "Info")
                : new(ControlId, "Inconclusive", reason, "NotAssessed", "Info"));
        }
        return new(request.ContractVersion, PluginExecutionOutcome.Succeeded, checks, [new PluginEvidenceRef(checks[0].Summary, evidence)], []);
    }

    private static readonly HashSet<string> CredentialSegments = new(StringComparer.Ordinal)
    {
        "password", "passwords", "passwd", "pwd", "credential", "credentials", "secret", "secrets", "mfa", "otp", "totp", "2fa", "apikey", "apikeys", "pin",
        "login", "signin", "logon", "logout", "signout", "authenticate", "token", "tokens", "oauth", "oauth2", "refresh", "refreshtoken", "session", "sessions",
    };
    private static readonly HashSet<string> CredentialFieldNames = new(StringComparer.Ordinal)
    {
        "password", "passwd", "pwd", "pass", "newpassword", "oldpassword", "currentpassword", "confirmpassword", "passwordconfirmation", "passwordconfirm",
        "secret", "clientsecret", "apikey", "apisecret", "privatekey", "pin", "otp", "totp", "mfasecret",
    };
    private static string Normalized(string text) => new string(text.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();
    public static bool CredentialField(string name) => CredentialFieldNames.Contains(Normalized(name));
    private static bool AltersCredentials(ContractBodies.Operation operation) => AltersCredentials(operation.Path);
    public static bool AltersCredentials(string path)
        => path.Split('/', StringSplitOptions.RemoveEmptyEntries).Where(segment => !segment.StartsWith('{')).Select(Normalized)
            .Any(segment => CredentialSegments.Contains(segment) || CredentialFragments.Any(segment.Contains));
    private static readonly string[] CredentialFragments = ["password", "passwd", "credential", "secret", "apikey"];

    // Corpo + marcadores (campo → valor único enviado). Marcador: "snt" + 12 hex (alfanumérico, passa em validação
    // de username/slug comum); campo com cara de e-mail recebe "snt…@example.com". Credencial, enum, formatos
    // estruturados (uuid, data, uri) e tipos não textuais mantêm a amostra do contrato.
    internal sealed record Body(string Json, IReadOnlyDictionary<string, string> Markers);

    internal static Body Synthesize(JsonElement[] fields, List<Extra> extras)
    {
        var markers = new Dictionary<string, string>(StringComparer.Ordinal);
        var root = ContractBodies.Build(fields, field =>
        {
            var name = ContractBodies.Name(field);
            var leaf = name[(name.LastIndexOf('.') + 1)..];
            if (ContractBodies.Type(field) != "string" || ContractBodies.FirstEnum(field) is not null || CredentialField(leaf)) return (false, null);
            var format = ContractBodies.Format(field);
            var token = "snt" + Guid.NewGuid().ToString("N")[..12];
            var value = format switch
            {
                "email" => token + "@example.com",
                null or "" => Normalized(leaf).Contains("email", StringComparison.Ordinal) || Normalized(leaf) == "mail" ? token + "@example.com" : token,
                _ => null,
            };
            if (value is null) return (false, null);
            markers[name] = value;
            return (true, JsonValue.Create(value));
        });
        foreach (var extra in extras) root[extra.Name] = extra.Value.DeepClone();
        return new(root.ToJsonString(), markers);
    }

    // A resposta é uma representação do registro enviado? Com marcadores: algum aparece como valor. Sem marcadores
    // (corpo só numérico/enum): algum campo enviado volta com o mesmo nome e valor. Mensagem genérica não conta.
    internal static bool Represents(string text, Body body)
    {
        var leaves = Leaves(text);
        if (leaves.Count == 0) return false;
        if (body.Markers.Count > 0) return leaves.Any(leaf => leaf.Value is JsonValue value && value.GetValueKind() == JsonValueKind.String && body.Markers.Values.Contains(value.GetValue<string>(), StringComparer.Ordinal));
        var sent = Leaves(body.Json);
        return leaves.Any(leaf => sent.Any(s => string.Equals(s.Name, leaf.Name, StringComparison.OrdinalIgnoreCase) && s.Value is not null && leaf.Value is not null && JsonNode.DeepEquals(s.Value, leaf.Value)));
    }

    private const int MaxReadBacks = 6;

    // Leitura de confirmação: (1) GET de item cujo único parâmetro de caminho tem o nome de um campo marcado
    // (/users/{username} ← username), uma vez para a base e outra para o ataque; (2) GETs sem parâmetro obrigatório,
    // mais próximos do caminho da operação primeiro (prefixo comum). Nunca lê rota com nome de ação (createdb,
    // reset, purge...): um GET destrutivo apagaria a prova e o laboratório. Junta o que TODAS as leituras mostram
    // do registro (listagens são projeções diferentes do mesmo registro).
    private static async Task<(List<(string Name, JsonNode? Value)> Attack, List<(string Name, JsonNode? Value)> Baseline, string[] Paths)> ReadBackAsync(
        HttpClient client, string origin, List<ContractBodies.ReadOperation> reads, ContractBodies.Operation candidate, Body baseline, Body attack, CancellationToken ct)
    {
        var attackLeaves = new List<(string, JsonNode?)>();
        var baselineLeaves = new List<(string, JsonNode?)>();
        var paths = new List<string>();
        var safe = reads.Where(read => !StateChangingRoutes.IsStateChanging(read.Path)).ToList();
        var plan = new List<(string Path, string Shown)>();

        foreach (var read in safe.Where(read => read.PathParams.Length == 1 && !read.QueryParams.Any(RequiredParameter)))
        {
            var parameter = read.PathParams[0].GetProperty("name").GetString() ?? "";
            var field = attack.Markers.Keys.FirstOrDefault(key => Normalized(key[(key.LastIndexOf('.') + 1)..]) == Normalized(parameter));
            if (field is null) continue;
            foreach (var body in new[] { attack, baseline })
                if (body.Markers.TryGetValue(field, out var marker))
                    plan.Add((read.Path.Replace("{" + parameter + "}", Uri.EscapeDataString(marker), StringComparison.Ordinal), read.Path));
        }
        var segments = candidate.Path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        foreach (var read in safe.Where(read => read.PathParams.Length == 0 && !read.QueryParams.Any(RequiredParameter))
            .OrderByDescending(read => read.Path.Split('/', StringSplitOptions.RemoveEmptyEntries).Zip(segments).TakeWhile(pair => pair.First == pair.Second).Count())
            .ThenBy(read => read.Path.Length))
            plan.Add((read.Path, read.Path));

        foreach (var (path, shown) in plan.DistinctBy(item => item.Path, StringComparer.Ordinal).Take(MaxReadBacks))
        {
            ct.ThrowIfCancellationRequested();
            if (!Uri.TryCreate(origin + path, UriKind.Absolute, out var uri)) continue;
            var (status, text, _, _) = await SendAsync(client, "GET", uri, null, ct);
            paths.Add(shown + " → " + status);
            if (status is < 200 or >= 300) continue;
            foreach (var marker in attack.Markers.Values) attackLeaves.AddRange(Record(text, marker));
            foreach (var marker in baseline.Markers.Values) baselineLeaves.AddRange(Record(text, marker));
        }
        return (attackLeaves, baselineLeaves, paths.ToArray());
    }

    private static bool RequiredParameter(JsonElement parameter) => parameter.TryGetProperty("required", out var required) && required.ValueKind == JsonValueKind.True;

    // Folhas do objeto (mais interno) que traz o marcador como valor direto. JSON truncado (listagem maior que o
    // limite do gateway) cai no modo tolerante: o objeto plano entre o '{' anterior e o '}' seguinte ao marcador.
    public static List<(string Name, JsonNode? Value)> Record(string text, string marker)
    {
        var result = new List<(string, JsonNode?)>();
        if (!text.Contains(marker, StringComparison.Ordinal)) return result;
        JsonNode? root = null;
        try { root = JsonNode.Parse(text); } catch (JsonException) { }
        if (root is not null) { Find(root, marker, result, 0); return result; }
        var quoted = JsonSerializer.Serialize(marker);
        for (var at = text.IndexOf(quoted, StringComparison.Ordinal); at >= 0 && result.Count < 200; at = text.IndexOf(quoted, at + quoted.Length, StringComparison.Ordinal))
        {
            var open = text.LastIndexOf('{', at);
            var close = text.IndexOf('}', at);
            if (open < 0 || close < 0) continue;
            try { if (JsonNode.Parse(text[open..(close + 1)]) is JsonObject flat) foreach (var (key, value) in flat) if (value is JsonValue) result.Add((key, value)); }
            catch (JsonException) { }
        }
        return result;
    }

    private static void Find(JsonNode node, string marker, List<(string, JsonNode?)> output, int depth)
    {
        if (depth > 8 || output.Count > 200) return;
        if (node is JsonObject obj)
        {
            if (obj.Any(pair => pair.Value is JsonValue value && value.GetValueKind() == JsonValueKind.String && value.GetValue<string>() == marker))
                foreach (var (key, value) in obj) { if (value is JsonValue) output.Add((key, value)); }
            foreach (var (_, child) in obj) if (child is JsonObject or JsonArray) Find(child, marker, output, depth + 1);
        }
        else if (node is JsonArray array) foreach (var item in array) if (item is not null) Find(item, marker, output, depth + 1);
    }

    private static string Observed(string observation, string[] readBack) => observation switch
    {
        "location" => "valor enviado voltou na leitura do recurso via Location",
        "read-back" => "valor enviado apareceu no registro criado, lido de volta por " + string.Join(", ", readBack.Take(3)),
        _ => "valor enviado voltou na resposta",
    };

    // Extras que o contrato não declara (por nome), com valor canário rastreável.
    private static List<Extra> ChooseExtras(HashSet<string> declared)
    {
        var token = Guid.NewGuid().ToString("N")[..8];
        var extras = new List<Extra>();
        foreach (var name in StringExtras) if (!declared.Contains(name)) extras.Add(new(name, JsonValue.Create("SNT-" + token + "-" + name)!));
        foreach (var name in BooleanExtras) if (!declared.Contains(name)) extras.Add(new(name, JsonValue.Create(true)!));
        foreach (var name in NumberExtras) if (!declared.Contains(name)) extras.Add(new(name, JsonValue.Create(987654)!));
        return extras;
    }

    private static async Task<(int Status, string Text, string? Location, Dictionary<string, string> Headers)> SendAsync(HttpClient client, string method, Uri uri, string? body, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(new HttpMethod(method), uri);
        if (body is not null) message.Content = new StringContent(body, Encoding.UTF8, "application/json");
        using var response = await client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct);
        var text = await ScopedHttp.ReadPrefixAsync(response, ct);
        var headers = response.Headers.Concat(response.Content.Headers).Where(h => !h.Key.StartsWith("X-Sentinel-", StringComparison.OrdinalIgnoreCase)).Take(12)
            .ToDictionary(h => h.Key, h => { var v = string.Join(", ", h.Value); return v.Length > 100 ? v[..100] : v; });
        return ((int)response.StatusCode, text, response.Headers.Location?.ToString(), headers);
    }

    private static List<(string Name, JsonNode? Value)> Leaves(string text)
    {
        var result = new List<(string, JsonNode?)>();
        try { Walk(JsonNode.Parse(text), result, 0); } catch (JsonException) { }
        return result;
    }

    private static void Walk(JsonNode? node, List<(string, JsonNode?)> output, int depth)
    {
        if (depth > 6 || output.Count > 400) return;
        if (node is JsonObject obj) foreach (var (key, value) in obj) { if (value is JsonValue) output.Add((key, value)); else Walk(value, output, depth + 1); }
        else if (node is JsonArray array) foreach (var item in array.Take(20)) Walk(item, output, depth + 1);
    }

    private static bool Matches((string Name, JsonNode? Value) leaf, Extra extra)
        => string.Equals(leaf.Name, extra.Name, StringComparison.OrdinalIgnoreCase) && leaf.Value is JsonValue value && JsonNode.DeepEquals(value, extra.Value);

    private static PluginExecutionResult Inconclusive(PluginExecutionRequest request, string reason) =>
        new(request.ContractVersion, PluginExecutionOutcome.Inconclusive,
            [new PluginCheckResult(ControlId, "Inconclusive", reason, "NotAssessed", "Info")], [new PluginEvidenceRef(reason, "mass-assignment-unavailable")], []);
}
