using System.IO.Compression;
using System.Net.Http.Json;
using System.Text.Json;
using Sentinel.Core;
using Sentinel.Execution;

namespace Sentinel.IntegrationTests.Benchmark;

// Benchmark com verdade conhecida contra o VAmPI (API vulnerável de propósito, com interruptor
// vulnerable=1/0). Opt-in: só executa quando scripts/benchmark-vampi.ps1 define as variáveis abaixo e sobe
// os dois containers fixados por digest em loopback. Mede, não aprova: o teste só exige que as auditorias
// terminem; o resultado é o placar gravado em SENTINEL_BENCHMARK_OUTPUT.
//   SENTINEL_BENCHMARK_VAMPI_VULNERABLE / _SECURE  URLs base dos dois modos (ex.: http://127.0.0.1:15100/)
//   SENTINEL_BENCHMARK_VAMPI_SOURCE                código-fonte extraído da própria imagem (para SUP/SRC/OpenAPI)
//   SENTINEL_BENCHMARK_OUTPUT                      pasta de saída (fora do C:)
[Trait("Category", "Benchmark")]
public sealed class VampiBenchmarkTests
{
    private static readonly JsonSerializerOptions Json = BenchmarkScorer.Json;
    private static string GroundTruthPath => Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../benchmarks/vampi/ground-truth.json"));

    [Fact]
    public async Task Vampi_vulneravel_e_seguro_contra_o_gabarito()
    {
        var vulnerable = Environment.GetEnvironmentVariable("SENTINEL_BENCHMARK_VAMPI_VULNERABLE");
        var secure = Environment.GetEnvironmentVariable("SENTINEL_BENCHMARK_VAMPI_SECURE");
        var source = Environment.GetEnvironmentVariable("SENTINEL_BENCHMARK_VAMPI_SOURCE");
        var output = Environment.GetEnvironmentVariable("SENTINEL_BENCHMARK_OUTPUT");
        if (vulnerable is null || secure is null || source is null || output is null) return; // fora do benchmark explícito
        // Variante assistida: a mesma spec também é enviada como openapi.yml na raiz, para separar "o Sentinel
        // não achou a spec" de "o Sentinel não detecta a falha". O placar registra a variante.
        var assisted = Environment.GetEnvironmentVariable("SENTINEL_BENCHMARK_ASSIST_OPENAPI") == "1";
        var truth = BenchmarkScorer.Load(GroundTruthPath);
        var started = DateTimeOffset.UtcNow;
        var folder = Path.Combine(output, started.ToString("yyyyMMdd-HHmmss") + (assisted ? "-assisted" : "-asis"));
        Directory.CreateDirectory(folder);

        using var host = new SentinelApiFactory { PluginMode = "container",
            PluginImage = Environment.GetEnvironmentVariable("SENTINEL_TEST_PLUGIN_IMAGE") ?? throw new InvalidOperationException("Imagem real do sandbox obrigatória.") };
        using var client = host.CreateClient();
        // O token de operador do provedor de teste vale 10 minutos; o benchmark leva mais que isso.
        Renew = () => client.DefaultRequestHeaders.Authorization = new("Bearer", host.Identity.Token());
        var scores = new List<ModeScore>();
        foreach (var (mode, baseUrl) in new[] { ("vulnerable", vulnerable), ("secure", secure) })
        {
            List<AuditRun> run;
            try { run = await RunModeAsync(host, client, mode, new Uri(baseUrl), source, assisted); }
            catch (Exception error)
            {
                // O placar precisa explicar por que um modo não terminou, mesmo quando o console se perde.
                await File.WriteAllTextAsync(Path.Combine(folder, $"{mode}-error.txt"), error.ToString());
                throw;
            }
            await File.WriteAllTextAsync(Path.Combine(folder, $"{mode}-controls.json"), JsonSerializer.Serialize(run, Json));
            scores.Add(BenchmarkScorer.Score(truth, mode, run.SelectMany(audit => audit.Controls).ToArray()));
        }
        await File.WriteAllTextAsync(Path.Combine(folder, "score.json"), JsonSerializer.Serialize(scores, Json));
        await File.WriteAllTextAsync(Path.Combine(folder, "score.md"), BenchmarkScorer.Markdown(truth, scores, started, assisted ? "assistida (spec também como openapi.yml)" : "como está"));
    }

    // Repontua uma pasta de resultados já coletada (SENTINEL_BENCHMARK_RESCORE) com o gabarito atual, sem
    // tocar no alvo: útil depois de refinar o gabarito com casos verificados.
    [Fact]
    public async Task Repontuar_resultados_existentes()
    {
        var folder = Environment.GetEnvironmentVariable("SENTINEL_BENCHMARK_RESCORE");
        if (folder is null) return;
        var truth = BenchmarkScorer.Load(GroundTruthPath);
        var scores = new List<ModeScore>();
        foreach (var mode in new[] { "vulnerable", "secure" })
        {
            var runs = JsonSerializer.Deserialize<List<AuditRun>>(await File.ReadAllTextAsync(Path.Combine(folder, $"{mode}-controls.json")), Json)!;
            scores.Add(BenchmarkScorer.Score(truth, mode, runs.SelectMany(run => run.Controls).ToArray()));
        }
        var variant = folder.EndsWith("-assisted", StringComparison.Ordinal) ? "assistida (spec também como openapi.yml)" : "como está";
        await File.WriteAllTextAsync(Path.Combine(folder, "score.json"), JsonSerializer.Serialize(scores, Json));
        await File.WriteAllTextAsync(Path.Combine(folder, "score.md"), BenchmarkScorer.Markdown(truth, scores, Directory.GetCreationTimeUtc(folder), variant + ", repontuado"));
    }

    // Events: histórico completo de execução (gateway, recusas, diagnósticos), para triagem de "não avaliado".
    private sealed record AuditRun(string Label, string Action, string TargetUrl, string State, string? PolicyReason, AuditControlResult[] Controls, string[]? Events = null, Dictionary<string, string>? Evidence = null);

    private static async Task<List<AuditRun>> RunModeAsync(SentinelApiFactory host, HttpClient client, string mode, Uri baseUri, string sourceRoot, bool assisted)
    {
        using var target = new HttpClient { BaseAddress = baseUri, Timeout = TimeSpan.FromSeconds(15) };
        var runs = new List<AuditRun>();
        var project = await Post<SentinelProject>(client, "/api/v1/projects",
            new CreateProjectRequest($"Benchmark VAmPI {mode} {Guid.NewGuid():N}", "Benchmark com gabarito (VAmPI).", ProjectPurposes.Software));

        // 1. Análise de fontes da própria imagem: SUP-01/SUP-04/SRC-API-01 e o inventário OpenAPI usado pelos ativos.
        using (var zip = new ByteArrayContent(ZipSource(sourceRoot, assisted)))
        {
            zip.Headers.ContentType = new("application/zip");
            var sourceUrl = $"/api/v1/projects/{project.Id}/source-snapshots";
            Renew();
            // A origem precisa ser a mesma das auditorias ativas: o worker só entrega aos plugins o inventário
            // OpenAPI de auditorias de fontes com a mesma DataOrigin.
            var upload = await client.PostAsync($"{sourceUrl}?sourceKey=vampi-{mode}&revision=7ba0b0a8&dataOrigin={DataOrigins.Software}", zip);
            upload.EnsureSuccessStatusCode();
            using var snapshot = JsonDocument.Parse(await upload.Content.ReadAsStringAsync());
            var audit = await Post<Audit>(client, $"{sourceUrl}/{snapshot.RootElement.GetProperty("id").GetGuid()}/audits", new { });
            runs.Add(await WaitAsync(client, audit, "source", "source-analysis"));
            host.PurgeSnapshots(project.Id);
        }

        var scope = await Post<AuthorizedScope>(client, $"/api/v1/projects/{project.Id}/scopes", new CreateScopeRequest(baseUri.AbsoluteUri, "laboratorio",
            DateTimeOffset.UtcNow.AddMinutes(90), new ScopeRules(null, ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
                ["simulated", "lab-active", "authenticated-lab"], ["/createdb"])));
        var login = new Uri(baseUri, "users/v1/login").AbsoluteUri;
        var primary = await Post<TargetCredentialInfo>(client, $"/api/v1/projects/{project.Id}/target-credentials", new CreateTargetCredential(scope.Id,
            "Benchmark name1", "Reader", "Synthetic", "", DateTimeOffset.UtcNow.AddMinutes(85), "JsonLogin",
            new JsonLoginInput(new(login, "username", "password", "auth_token", Enumeration: new("data.username", "message"), Lockout: new("data.username")),
                "name1", "pass1", ExpectedIdentity: "name1", ComparisonUsername: "sentinel-benchmark-nonexistent", SyntheticPassword: "Sentinel-Benchmark-Invalid-1")));
        var secondary = await Post<TargetCredentialInfo>(client, $"/api/v1/projects/{project.Id}/target-credentials", new CreateTargetCredential(scope.Id,
            "Benchmark name2", "Reader", "Synthetic", "", DateTimeOffset.UtcNow.AddMinutes(85), "JsonLogin",
            new JsonLoginInput(new(login, "username", "password", "auth_token"), "name2", "pass2")));

        // 2. Cada auditoria parte do banco recém-recriado: plugins de escrita não contaminam a seguinte.
        async Task Run(string label, string action, string path, Guid? credential = null, Guid? second = null, string[]? extra = null)
        {
            // O SQLite do VAmPI às vezes responde 500 ("database is locked") logo após a auditoria anterior; repete
            // algumas vezes antes de desistir, como o script faz ao subir os alvos.
            for (var attempt = 1; ; attempt++)
            {
                using var reset = await target.GetAsync("createdb");
                if (reset.IsSuccessStatusCode) break;
                if (attempt >= 8) reset.EnsureSuccessStatusCode();
                await Task.Delay(TimeSpan.FromSeconds(2));
            }
            var url = new Uri(baseUri, path).AbsoluteUri;
            var audit = await Post<Audit>(client, $"/api/v1/projects/{project.Id}/audits", new RequestAuditRequest(url, action, action != "simulated",
                credential, credential is null ? null : "allow", false, DataOrigins.Software, second, extra));
            runs.Add(await WaitAsync(client, audit, label, action));
        }
        await Run("passive-root", "simulated", "");
        await Run("active-protected", "lab-active", "me");
        await Run("active-login", "lab-active", "users/v1/login", extra: ["sentinel.lab.auth-brute"]);
        await Run("authenticated", "authenticated-lab", "me", primary.Id, secondary.Id, ["sentinel.lab.auth-enum", "sentinel.lab.auth-lockout"]);
        return runs;
    }

    private static byte[] ZipSource(string root, bool assisted)
    {
        using var bytes = new MemoryStream();
        using (var zip = new ZipArchive(bytes, ZipArchiveMode.Create, true))
        {
            foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                var relative = Path.GetRelativePath(root, file).Replace('\\', '/');
                if (relative.Split('/').Any(part => part.StartsWith('.') || part == "__pycache__") || relative.EndsWith(".db", StringComparison.Ordinal)) continue;
                var entry = zip.CreateEntry(relative);
                using var stream = entry.Open();
                using var input = File.OpenRead(file);
                input.CopyTo(stream);
            }
            if (assisted)
            {
                var entry = zip.CreateEntry("openapi.yml");
                using var stream = entry.Open();
                using var input = File.OpenRead(Path.Combine(root, "openapi_specs", "openapi3.yml"));
                input.CopyTo(stream);
            }
        }
        return bytes.ToArray();
    }

    private static Action Renew = () => { };

    private static async Task<T> Post<T>(HttpClient client, string url, object body)
    {
        Renew();
        var response = await client.PostAsJsonAsync(url, body, Json);
        if (!response.IsSuccessStatusCode) throw new InvalidOperationException($"{url} -> {(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    private static async Task<AuditRun> WaitAsync(HttpClient client, Audit audit, string label, string action)
    {
        var deadline = DateTimeOffset.UtcNow.AddMinutes(15);
        while (!AuditStates.IsTerminal(audit.State) && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(1000);
            Renew();
            audit = (await client.GetFromJsonAsync<Audit>($"/api/v1/audits/{audit.Id}", Json))!;
        }
        Assert.True(AuditStates.IsTerminal(audit.State), $"{label}: auditoria não terminou ({audit.State}).");
        var events = new List<string>();
        string? before = null;
        do
        {
            Renew();
            var page = (await client.GetFromJsonAsync<ExecutionEventsPage>($"/api/v1/audits/{audit.Id}/execution/events?pageSize=100" + (before is null ? "" : $"&beforeId={before}"), Json))!;
            events.AddRange(page.Items.Select(item => $"{item.AtUtc:HH:mm:ss.fff} {item.Kind} {item.Detail}"));
            before = page.NextBeforeId;
        } while (before is not null && events.Count < 5000);
        events.Reverse();
        // Evidência verificada de cada plugin (recortada), exceto o inventário OpenAPI, que é grande e já está no snapshot.
        var evidence = new Dictionary<string, string>();
        foreach (var item in audit.Evidence.Where(item => item.Artifact is not null && item.Artifact.SourcePluginId != "sentinel.source.openapi"))
        {
            Renew();
            var response = await client.GetAsync($"/api/v1/audits/{audit.Id}/evidence/{item.Id}/artifact");
            var text = response.IsSuccessStatusCode ? await response.Content.ReadAsStringAsync() : $"HTTP {(int)response.StatusCode}";
            evidence[$"{item.Artifact!.SourcePluginId}#{evidence.Count}"] = text.Length > 32768 ? text[..32768] + "…" : text;
        }
        return new(label, action, audit.TargetUri.AbsoluteUri, audit.State.ToString(), audit.PolicyReason, audit.Controls.ToArray(), events.ToArray(), evidence);
    }
}
