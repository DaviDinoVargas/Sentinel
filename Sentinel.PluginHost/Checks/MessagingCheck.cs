using System.Text.Json;
using Sentinel.Contracts;

namespace Sentinel.PluginHost.Checks;

// Grupo N (mensageria) por análise estática do snapshot somente leitura, sem rede e sem broker (MessagingScanner).
// MQ-01 — topologia declarada (Informational) e fila durável sem dead-letter (Failed/Inferred Low): mensagem rejeitada
//   ou expirada some ou volta para a mesma fila. Políticas de dead-letter no repositório contam; políticas aplicadas
//   no broker por fora do código não são visíveis (limitação declarada).
// MQ-02 — credencial ou dado financeiro publicado em mensagem, pelo nome do valor (Inferred Low).
// MQ-04 — usuário padrão guest, guest liberado fora do loopback, permissão total de usuário de serviço, AMQP/Kafka
//   sem TLS para host não local (Confirmed-by-inspection: está escrito na configuração).
// MQ-05 — nack/reject que reenfileira sem limite de tentativas por perto e sem limite de entregas no repositório
//   (Inferred Medium): poison message gira sem fim, consumindo CPU e bloqueando a fila.
// MQ-03 (idempotência) e MQ-06 (profundidade/idade monitoradas) exigem comportamento real e ficam para o modo dinâmico.
public sealed class MessagingCheck : IIsolatedCheck
{
    private const int MaximumFiles = 20_000;
    private const int MaximumResults = 25;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly string[] Controls = ["MQ-01", "MQ-02", "MQ-04", "MQ-05"];

    public async Task<PluginExecutionResult> RunAsync(PluginExecutionRequest request, CancellationToken ct)
    {
        if (request.SourceRoot != "/source" || !Directory.Exists(request.SourceRoot))
            return PluginExecutionResult.Failed(request.ContractVersion, "Snapshot somente leitura indisponível.");
        var root = request.SourceRoot;
        var files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
            .Select(file => (Full: file, Relative: Path.GetRelativePath(root, file).Replace('\\', '/')))
            .Where(file => MessagingScanner.IsCandidate(file.Relative) && !SourceOpenApiCheck.InSkippedDirectory(file.Relative) && !PrivacyCheck.IsNonProductionPath(file.Relative))
            .OrderBy(file => file.Relative, StringComparer.Ordinal).ToArray();
        var result = new MessagingScanner.Result();
        int scanned = 0, skipped = 0;
        foreach (var file in files.Take(MaximumFiles))
        {
            ct.ThrowIfCancellationRequested();
            if (new FileInfo(file.Full).Length > SourceArchivePolicy.MaximumFileBytes) { skipped++; continue; }
            MessagingScanner.ScanFile(file.Relative, await File.ReadAllTextAsync(file.Full, ct), result);
            scanned++;
        }
        var notScanned = Math.Max(0, files.Length - MaximumFiles) + skipped;
        var checks = new List<PluginCheckResult>();
        var evidence = new List<PluginEvidenceRef>();
        if (!result.UsesMessaging)
        {
            var none = $"Nenhum uso de mensageria reconhecido em {scanned} arquivo(s) (bibliotecas AMQP/Kafka, definitions.json, rabbitmq.conf, URIs amqp://, declarações de fila).";
            foreach (var control in Controls) checks.Add(new(control, "Inconclusive", none, "NotAssessed", "Info"));
            evidence.Add(new(none, JsonSerializer.Serialize(new { kind = "messaging-static-v1", scannedFiles = scanned, notScannedFiles = notScanned, usesMessaging = false }, Json)));
            return new(request.ContractVersion, PluginExecutionOutcome.Inconclusive, checks, evidence, []);
        }
        var missingDeadLetter = Topology(result, checks);
        Publishes(result, checks);
        Configuration(result, checks);
        var unbounded = Requeues(result, checks);
        var take = 150;
        string Describe() => JsonSerializer.Serialize(new
        {
            kind = "messaging-static-v1", scannedFiles = scanned, notScannedFiles = notScanned, usesMessaging = true,
            libraries = result.Libraries, definitionFiles = result.DefinitionFiles, exchanges = result.Exchanges, bindings = result.Bindings,
            queues = result.Queues.Take(take).Select(queue => new
            {
                queue.File, queue.Line, queue.Source, queue.Name, queue.Dynamic, queue.Temporary,
                deadLetter = queue.DeadLetter || MessagingScanner.CoveredByPolicy(queue.Name, result.Policies, policy => policy.DeadLetter),
                deliveryLimit = queue.DeliveryLimit || MessagingScanner.CoveredByPolicy(queue.Name, result.Policies, policy => policy.DeliveryLimit),
            }),
            queueCount = result.Queues.Count, missingDeadLetter,
            policies = result.Policies.Take(50).Select(policy => new { policy.File, policy.Pattern, policy.DeadLetter, policy.DeliveryLimit }),
            configuration = result.Findings.Take(take).Select(finding => new { finding.Control, finding.File, finding.Line, finding.Rule, finding.Severity }),
            requeues = result.Requeues.Take(take), unboundedRequeues = unbounded, anyDeliveryLimit = result.AnyDeliveryLimit,
            publishes = result.Publishes.Take(take),
            truncated = result.Queues.Count > take || result.Findings.Count > take || result.Requeues.Count > take || result.Publishes.Count > take || notScanned > 0,
            limitations = new[]
            {
                "Topologia e políticas vêm só do repositório; políticas, usuários e permissões criados no broker por fora do código não são visíveis.",
                "Filas de framework (MassTransit, NServiceBus, Celery, Spring Cloud Stream) seguem convenção do framework (filas _error/DLQ automáticas) e não aparecem como declaração.",
                "Credencial/dado financeiro em mensagem é inferido pelo nome do valor publicado; objetos serializados inteiros não são inspecionados.",
                "MQ-03 (idempotência) e MQ-06 (profundidade/idade monitoradas) exigem broker real e não são avaliados aqui.",
            },
        }, Json);
        var details = Describe();
        while (details.Length > 14_000 && take > 0) { take = take > 20 ? take / 2 : take - 5; if (take < 0) take = 0; details = Describe(); }
        evidence.Add(new($"Mensageria: {result.Queues.Count} fila(s) declarada(s), {missingDeadLetter} sem dead-letter, {result.Findings.Count} achado(s) de configuração, {unbounded} reenfileiramento(s) sem limite, {result.Publishes.Count} publicação(ões) com credencial.", details));
        return new(request.ContractVersion, PluginExecutionOutcome.Succeeded, checks, evidence, []);
    }

    // Fila que pede dead-letter: durável/compartilhada, nome conhecido, não temporária e não é ela mesma DLQ/retry.
    public static bool NeedsDeadLetter(MessagingScanner.QueueDeclaration queue) =>
        !queue.Temporary && !queue.Dynamic && queue.Name.Length > 0 && !System.Text.RegularExpressions.Regex.IsMatch(queue.Name, @"(?i)dlq|dead|dlx|error|parking|poison|retry|delay|\.wait\b|_wait\b");

    private static int Topology(MessagingScanner.Result result, List<PluginCheckResult> checks)
    {
        var missing = result.Queues
            .Where(queue => NeedsDeadLetter(queue) && !queue.DeadLetter && !MessagingScanner.CoveredByPolicy(queue.Name, result.Policies, policy => policy.DeadLetter))
            .GroupBy(queue => queue.Name, StringComparer.Ordinal).Select(group => group.OrderBy(queue => queue.File, StringComparer.Ordinal).First())
            // A mesma fila declarada com dead-letter em outro ponto conta como coberta.
            .Where(queue => !result.Queues.Any(other => other.Name == queue.Name && other.DeadLetter))
            .OrderBy(queue => queue.Name, StringComparer.Ordinal).ToList();
        foreach (var queue in missing.Take(MaximumResults))
            checks.Add(new("MQ-01", "Failed",
                $"Fila \"{queue.Name}\" ({queue.Source}, {queue.File}:{queue.Line}) é declarada sem dead-letter (x-dead-letter-exchange ou política): mensagem rejeitada, expirada ou acima do limite é descartada ou volta para a mesma fila. Configure DLX/DLQ por argumento ou política.",
                "Inferred", "Low", Clip(queue.File, 768), Clip($"NO-DLQ:{queue.Name}", 128)));
        if (missing.Count > MaximumResults)
            checks.Add(new("MQ-01", "Failed", $"Mais {missing.Count - MaximumResults} fila(s) sem dead-letter; lista na evidência.", "Inferred", "Low"));
        var named = result.Queues.Where(queue => !queue.Temporary && !queue.Dynamic).Select(queue => queue.Name).Distinct(StringComparer.Ordinal).Count();
        checks.Add(new("MQ-01", "Informational",
            $"Topologia declarada no repositório: {named} fila(s) nomeada(s), {result.Exchanges} exchange(s), {result.Bindings} binding(s), {result.Policies.Count} política(s) com dead-letter/limite; bibliotecas: {(result.Libraries.Count == 0 ? "não identificadas" : string.Join(", ", result.Libraries))}. {missing.Count} fila(s) sem dead-letter. Consumidores ativos e políticas do broker em execução não são visíveis no código.",
            "Confirmed-by-inspection", "Info"));
        return missing.Count;
    }

    private static void Publishes(MessagingScanner.Result result, List<PluginCheckResult> checks)
    {
        var groups = result.Publishes.GroupBy(site => (site.File, Signature: string.Join(",", site.Names.Order(StringComparer.Ordinal))))
            .OrderBy(group => group.Key.File, StringComparer.Ordinal).ThenBy(group => group.Min(site => site.Line)).ToList();
        foreach (var group in groups.Take(MaximumResults))
        {
            var first = group.First();
            var lines = group.Select(site => site.Line).Distinct().Order().ToArray();
            checks.Add(new("MQ-02", "Failed",
                $"{first.File} (linha(s) {string.Join(", ", lines.Take(10))}) publica {string.Join(", ", first.Names)} ({string.Join(", ", first.Categories)}) via {first.Call}. Mensagens ficam em filas, DLQs, logs do broker e réplicas: envie uma referência opaca e busque o segredo no destino, ou cifre o campo. Inferido pelo nome do valor.",
                "Inferred", "Low", Clip(first.File, 768), Clip($"MQ-SECRET:{group.Key.Signature}", 128)));
        }
        if (groups.Count > MaximumResults)
            checks.Add(new("MQ-02", "Failed", $"Mais {groups.Count - MaximumResults} publicação(ões) com credencial ou dado financeiro; lista na evidência.", "Inferred", "Low"));
        if (groups.Count == 0)
            checks.Add(new("MQ-02", "Informational",
                "Nenhuma publicação com credencial ou dado financeiro identificável pelo nome do valor. Schema/versão das mensagens e conteúdo de objetos serializados não são avaliados estaticamente.",
                "Inferred", "Info"));
    }

    private static void Configuration(MessagingScanner.Result result, List<PluginCheckResult> checks)
    {
        var findings = result.Findings.Where(finding => finding.Control == "MQ-04").GroupBy(finding => finding.Key, StringComparer.Ordinal).Select(group => group.First())
            .OrderBy(finding => finding.Severity == "Medium" ? 0 : 1).ThenBy(finding => finding.File, StringComparer.Ordinal).ToList();
        foreach (var finding in findings.Take(MaximumResults))
            checks.Add(new("MQ-04", "Failed", finding.Summary, "Confirmed-by-inspection", finding.Severity, Clip(finding.File, 768), Clip(finding.Key, 128)));
        if (findings.Count > MaximumResults)
            checks.Add(new("MQ-04", "Failed", $"Mais {findings.Count - MaximumResults} achado(s) de credencial/transporte do broker; lista na evidência.", "Confirmed-by-inspection", "Low"));
        if (findings.Count == 0)
            checks.Add(new("MQ-04", "Informational",
                "Nenhum usuário padrão guest, guest liberado fora do loopback, permissão total de usuário de serviço ou conexão AMQP/Kafka sem TLS para host externo encontrado na configuração do repositório. Usuários e permissões do broker em execução não são verificados.",
                "Confirmed-by-inspection", "Info"));
    }

    private static int Requeues(MessagingScanner.Result result, List<PluginCheckResult> checks)
    {
        var unbounded = result.Requeues.Where(site => !site.Guarded).GroupBy(site => (site.File, site.Call)).Select(group => group.First())
            .OrderBy(site => site.File, StringComparer.Ordinal).ThenBy(site => site.Line).ToList();
        if (!result.AnyDeliveryLimit)
        {
            foreach (var site in unbounded.Take(MaximumResults))
                checks.Add(new("MQ-05", "Failed",
                    $"{site.File}:{site.Line} rejeita com reenfileiramento ({site.Call}) sem contador de tentativas por perto (x-death, redelivered, retry) e sem limite de entregas no repositório: uma poison message volta para a fila sem fim. Limite as tentativas (x-delivery-limit/fila quorum ou contador) e envie à DLQ.",
                    "Inferred", "Medium", Clip(site.File, 768), Clip($"REQUEUE:{site.File}:{site.Call}", 128)));
            if (unbounded.Count > MaximumResults)
                checks.Add(new("MQ-05", "Failed", $"Mais {unbounded.Count - MaximumResults} ponto(s) de reenfileiramento sem limite; lista na evidência.", "Inferred", "Medium"));
        }
        if (result.AnyDeliveryLimit || unbounded.Count == 0)
            checks.Add(new("MQ-05", "Informational",
                result.Requeues.Count == 0
                    ? "Nenhum nack/reject com reenfileiramento encontrado nos consumidores do repositório. Retentativas de framework e políticas do broker em execução não são avaliadas."
                    : $"{result.Requeues.Count} ponto(s) de reenfileiramento; {(result.AnyDeliveryLimit ? "há limite de entregas declarado no repositório (x-delivery-limit, política delivery-limit ou fila quorum — padrão de 20 entregas a partir do RabbitMQ 4.0)" : "todos com contador de tentativas por perto")}. Confirme que o limite cobre as filas desses consumidores e que o excedente vai para DLQ.",
                "Inferred", "Info"));
        return result.AnyDeliveryLimit ? 0 : unbounded.Count;
    }

    private static string Clip(string text, int maximum) => text.Length <= maximum ? text : text[..maximum];
}
