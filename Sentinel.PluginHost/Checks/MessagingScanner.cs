using System.Text.Json;
using System.Text.RegularExpressions;

namespace Sentinel.PluginHost.Checks;

// Mensageria por análise estática do snapshot (grupo N do catálogo), sem conectar a broker:
// - topologia declarada: definitions.json do RabbitMQ (filas, exchanges, bindings, políticas, usuários, permissões),
//   declarações em código (RabbitMQ.Client, pika, amqplib, Spring AMQP / cliente Java, amqp091-go, Bunny, php-amqplib)
//   e políticas de dead-letter aplicadas por rabbitmqctl set_policy, Terraform ou operador Kubernetes;
// - credencial padrão (guest) e transporte sem TLS em URIs amqp://, variáveis, rabbitmq.conf e configuração Kafka;
// - nack/reject com reenfileiramento sem limite de tentativas (poison message girando);
// - credencial ou dado financeiro publicado em mensagem, pelo nome do valor.
// Nenhum valor é exportado: senhas de URI nunca saem; usuário "guest" é nome público e aparece como regra.
public static partial class MessagingScanner
{
    public sealed record QueueDeclaration(string File, int Line, string Source, string Name, bool Dynamic, bool DeadLetter, bool DeliveryLimit, bool Temporary);
    public sealed record Policy(string File, string Pattern, bool DeadLetter, bool DeliveryLimit);
    public sealed record Finding(string Control, string File, int Line, string Rule, string Severity, string Summary, string Key);
    public sealed record RequeueSite(string File, int Line, string Call, bool Guarded);
    public sealed record PublishSite(string File, int Line, string Call, string[] Names, string[] Categories);

    public sealed class Result
    {
        public List<QueueDeclaration> Queues { get; } = [];
        public List<Policy> Policies { get; } = [];
        public List<Finding> Findings { get; } = [];
        public List<RequeueSite> Requeues { get; } = [];
        public List<PublishSite> Publishes { get; } = [];
        public SortedSet<string> Libraries { get; } = new(StringComparer.Ordinal);
        public int Exchanges { get; set; }
        public int Bindings { get; set; }
        public int DefinitionFiles { get; set; }
        public bool UsesMessaging => Libraries.Count > 0 || Queues.Count > 0 || DefinitionFiles > 0 || Findings.Count > 0 || Requeues.Count > 0 || Publishes.Count > 0;
        // Limite de entregas em algum ponto (política, argumento de fila ou fila quorum, que no RabbitMQ 4 tem limite padrão).
        public bool AnyDeliveryLimit => Queues.Any(queue => queue.DeliveryLimit) || Policies.Any(policy => policy.DeliveryLimit);
    }

    public static bool IsCandidate(string relativePath)
    {
        var name = Path.GetFileName(relativePath);
        if (LogStatementScanner.LanguageOf(relativePath) is not null) return true;
        if (name.StartsWith(".env", StringComparison.OrdinalIgnoreCase) || name is "Dockerfile" or "Gemfile" or "go.mod" or "Pipfile") return true;
        if (name.StartsWith("requirements", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)) return true;
        return Path.GetExtension(relativePath).ToLowerInvariant() is ".json" or ".yaml" or ".yml" or ".properties" or ".conf" or ".config" or ".toml"
            or ".ini" or ".xml" or ".csproj" or ".gradle" or ".kts" or ".sh" or ".ps1" or ".tf" or ".env";
    }

    public static void ScanFile(string relativePath, string content, Result result)
    {
        foreach (Match library in Library().Matches(content)) result.Libraries.Add(library.Value.ToLowerInvariant());
        var name = Path.GetFileName(relativePath).ToLowerInvariant();
        if (name.EndsWith(".json", StringComparison.Ordinal) && content.Contains("\"queues\"", StringComparison.Ordinal)) Definitions(relativePath, content, result);
        if (name is "rabbitmq.conf" or "rabbitmq.config" or "advanced.config") BrokerConfig(relativePath, content, result);
        if (content.Contains("dead-letter-exchange", StringComparison.Ordinal) || content.Contains("delivery-limit", StringComparison.Ordinal)) Policies(relativePath, content, result);
        Credentials(relativePath, content, result);
        if (LogStatementScanner.LanguageOf(relativePath) is { } language && Prefilter().IsMatch(content))
        {
            Declarations(relativePath, content, language, result);
            Requeues(relativePath, content, language, result);
            Publishes(relativePath, content, language, result);
        }
    }

    // ---------------- definitions.json ----------------

    private static void Definitions(string file, string content, Result result)
    {
        JsonDocument document;
        try { document = JsonDocument.Parse(content, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip, MaxDepth = 64 }); }
        catch (JsonException) { return; }
        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !Array(root, "queues", out _) && !Array(root, "exchanges", out _)) return;
            if (!new[] { "rabbit_version", "rabbitmq_version", "vhosts", "bindings", "users", "policies", "exchanges" }.Any(key => root.TryGetProperty(key, out _))) return;
            result.DefinitionFiles++;
            if (Array(root, "policies", out var policies))
                foreach (var policy in policies.EnumerateArray())
                {
                    if (Text(policy, "apply-to") is "exchanges") continue;
                    if (Text(policy, "pattern") is not { } pattern || !policy.TryGetProperty("definition", out var definition) || definition.ValueKind != JsonValueKind.Object) continue;
                    result.Policies.Add(new(file, pattern, definition.TryGetProperty("dead-letter-exchange", out _), definition.TryGetProperty("delivery-limit", out _)));
                }
            if (Array(root, "queues", out var queues))
                foreach (var queue in queues.EnumerateArray())
                {
                    if (Text(queue, "name") is not { } queueName) continue;
                    var arguments = queue.TryGetProperty("arguments", out var value) && value.ValueKind == JsonValueKind.Object ? value : default;
                    bool Has(string key) => arguments.ValueKind == JsonValueKind.Object && arguments.TryGetProperty(key, out _);
                    var quorum = arguments.ValueKind == JsonValueKind.Object && Text(arguments, "x-queue-type") == "quorum";
                    var temporary = queue.TryGetProperty("auto_delete", out var autoDelete) && autoDelete.ValueKind == JsonValueKind.True
                        || queue.TryGetProperty("exclusive", out var exclusive) && exclusive.ValueKind == JsonValueKind.True;
                    result.Queues.Add(new(file, LineOf(content, "\"" + queueName + "\""), "definitions", queueName, false, Has("x-dead-letter-exchange"), Has("x-delivery-limit") || quorum, temporary));
                }
            if (Array(root, "exchanges", out var exchanges)) result.Exchanges += exchanges.GetArrayLength();
            if (Array(root, "bindings", out var bindings)) result.Bindings += bindings.GetArrayLength();
            var administrators = new HashSet<string>(StringComparer.Ordinal);
            if (Array(root, "users", out var users))
                foreach (var user in users.EnumerateArray())
                {
                    if (Text(user, "name") is not { } userName) continue;
                    var tags = user.TryGetProperty("tags", out var tagValue) ? tagValue.ValueKind == JsonValueKind.Array ? string.Join(",", tagValue.EnumerateArray().Select(tag => tag.ToString())) : tagValue.ToString() : "";
                    if (tags.Contains("administrator", StringComparison.Ordinal)) administrators.Add(userName);
                    if (userName == "guest")
                        result.Findings.Add(new("MQ-04", file, LineOf(content, "\"guest\""), "definitions-guest", "Medium",
                            $"{file} declara o usuário padrão guest no broker. Remova-o e use um usuário por serviço.", $"MQ-GUEST:{file}"));
                }
            if (Array(root, "permissions", out var permissions))
                foreach (var permission in permissions.EnumerateArray())
                {
                    if (Text(permission, "user") is not { } userName || administrators.Contains(userName) || userName == "guest") continue;
                    if (Text(permission, "configure") == ".*" && Text(permission, "write") == ".*" && Text(permission, "read") == ".*")
                    {
                        var vhost = Text(permission, "vhost") ?? "/";
                        result.Findings.Add(new("MQ-04", file, LineOf(content, "\"" + userName + "\""), "full-permissions", "Low",
                            $"{file}: o usuário {userName} tem permissão total (.* em configure, write e read) no vhost {vhost}. Restrinja às filas e exchanges do próprio serviço.",
                            $"MQ-PERM:{userName}@{vhost}"));
                    }
                }
        }
    }

    private static bool Array(JsonElement element, string name, out JsonElement value) =>
        element.TryGetProperty(name, out value) && value.ValueKind == JsonValueKind.Array;

    private static string? Text(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    // ---------------- rabbitmq.conf / advanced.config ----------------

    private static void BrokerConfig(string file, string content, Result result)
    {
        var name = Path.GetFileName(file).ToLowerInvariant();
        if (LoopbackOpen().Match(content) is { Success: true } loopback)
            result.Findings.Add(new("MQ-04", file, LineAt(content, loopback.Index), "guest-remote", "Medium",
                $"{file} libera o usuário guest para conexões fora do loopback (loopback_users). Remova guest e mantenha a restrição padrão.", $"MQ-LOOPBACK:{file}"));
        if (name != "rabbitmq.conf") return;
        if (DefaultUserGuest().Match(content) is { Success: true } user)
            result.Findings.Add(new("MQ-04", file, LineAt(content, user.Index), "default-user", "Low",
                $"{file} define o usuário padrão do broker como guest. Defina um usuário próprio por ambiente e por serviço.", $"MQ-DEFAULT-USER:{file}"));
        if (!SslListener().IsMatch(content) && !TcpListenerNone().IsMatch(content))
            result.Findings.Add(new("MQ-04", file, 1, "no-tls-listener", "Low",
                $"{file} não configura listener TLS (listeners.ssl) e mantém o listener AMQP em texto claro. Ative TLS e, fora de rede local, desative listeners.tcp.", $"MQ-NO-TLS-LISTENER:{file}"));
    }

    // ---------------- políticas de dead-letter fora do definitions.json ----------------

    private static void Policies(string file, string content, Result result)
    {
        foreach (Match command in SetPolicy().Matches(content))
        {
            var tokens = Tokens(command.Groups["args"].Value);
            var positional = new List<string>();
            for (var index = 0; index < tokens.Count; index++)
            {
                var token = tokens[index];
                if (token.StartsWith("-", StringComparison.Ordinal)) { if (!token.Contains('=') && token is "-p" or "--vhost" or "--priority" or "--apply-to") index++; continue; }
                positional.Add(token);
            }
            if (positional.Count < 3) continue;
            var definition = string.Join(" ", positional.Skip(2));
            result.Policies.Add(new(file, positional[1], definition.Contains("dead-letter-exchange", StringComparison.Ordinal), definition.Contains("delivery-limit", StringComparison.Ordinal)));
        }
        if (Path.GetExtension(file).ToLowerInvariant() is not (".tf" or ".yaml" or ".yml")) return; // JSON de definições já é lido por Definitions
        var patterns = PolicyPattern().Matches(content);
        for (var index = 0; index < patterns.Count; index++)
        {
            var start = patterns[index].Index + patterns[index].Length;
            var end = index + 1 < patterns.Count ? patterns[index + 1].Index : Math.Min(content.Length, start + 1200);
            var window = content[start..Math.Min(end, start + 1200)];
            var deadLetter = window.Contains("dead-letter-exchange", StringComparison.Ordinal);
            var limit = window.Contains("delivery-limit", StringComparison.Ordinal);
            var pattern = patterns[index].Groups["pattern"].Value;
            if (patterns[index].Groups["quote"].Value == "\"") pattern = pattern.Replace("\\\\", "\\", StringComparison.Ordinal); // "^a\\." em HCL/YAML/JSON é ^a\.
            if (deadLetter || limit) result.Policies.Add(new(file, pattern, deadLetter, limit));
        }
    }

    private static List<string> Tokens(string text)
    {
        var tokens = new List<string>();
        foreach (Match token in ShellToken().Matches(text)) tokens.Add(token.Groups["q"].Success ? token.Groups["q"].Value : token.Groups["d"].Success ? token.Groups["d"].Value : token.Value);
        return tokens;
    }

    public static bool CoveredByPolicy(string queue, IEnumerable<Policy> policies, Func<Policy, bool> kind)
    {
        foreach (var policy in policies.Where(kind))
            try { if (Regex.IsMatch(queue, policy.Pattern, RegexOptions.None, TimeSpan.FromMilliseconds(100))) return true; }
            catch (ArgumentException) { }
            catch (RegexMatchTimeoutException) { }
        return false;
    }

    // ---------------- credenciais e transporte ----------------

    private static void Credentials(string file, string content, Result result)
    {
        foreach (Match uri in AmqpUri().Matches(content))
        {
            var host = uri.Groups["host"].Value.ToLowerInvariant();
            if (IsPlaceholder(host)) continue;
            var line = LineAt(content, uri.Index);
            var local = IsLocalHost(host);
            var user = uri.Groups["user"].Value;
            if (user == "guest" && (!uri.Groups["pass"].Success || uri.Groups["pass"].Value is "guest" or ""))
                result.Findings.Add(new("MQ-04", file, line, "guest-uri", local ? "Low" : "Medium",
                    local ? $"{file}:{line} usa a credencial padrão guest em uma URI AMQP local; aceitável só em desenvolvimento — não promova essa configuração."
                          : $"{file}:{line} usa a credencial padrão guest em uma URI AMQP para {host}. Crie um usuário por serviço e remova guest do broker.",
                    $"MQ-GUEST-URI:{file}:{host}"));
            if (uri.Groups["scheme"].Value.Equals("amqp", StringComparison.OrdinalIgnoreCase) && !local && host.Contains('.'))
                result.Findings.Add(new("MQ-04", file, line, "plaintext-uri", "Low",
                    $"{file}:{line} conecta ao broker {host} por amqp:// (sem TLS). Use amqps:// com verificação de certificado.", $"MQ-PLAINTEXT:{file}:{host}"));
        }
        if (GuestSetting().Match(content) is { Success: true } setting && MessagingContext().IsMatch(content))
            result.Findings.Add(new("MQ-04", file, LineAt(content, setting.Index), "guest-setting", "Low",
                $"{file}:{LineAt(content, setting.Index)} configura o usuário padrão guest para o broker. Use um usuário próprio por serviço e ambiente.", $"MQ-GUEST-SETTING:{file}"));
        if (KafkaPlaintext().Match(content) is { Success: true } kafka)
            result.Findings.Add(new("MQ-04", file, LineAt(content, kafka.Index), "kafka-plaintext", "Low",
                $"{file}:{LineAt(content, kafka.Index)} configura Kafka com protocolo PLAINTEXT/SASL_PLAINTEXT (sem TLS). Use SSL ou SASL_SSL fora de rede local.", $"MQ-KAFKA-PLAINTEXT:{file}"));
    }

    private static bool IsLocalHost(string host) =>
        host is "localhost" or "127.0.0.1" or "::1" or "[::1]" or "0.0.0.0" or "host.docker.internal" || host.EndsWith(".localhost", StringComparison.Ordinal);

    private static bool IsPlaceholder(string host) =>
        host.Length == 0 || host.IndexOfAny(['$', '{', '}', '%', '<', '>']) >= 0 || host.Contains("example", StringComparison.Ordinal) || host is "host" or "hostname" or "your-host" or "server";

    // ---------------- declarações em código ----------------

    private static readonly HashSet<string> QueueMethods = new(StringComparer.Ordinal) { "queuedeclare", "queuedeclareasync", "queue_declare", "assertqueue" };
    private static readonly HashSet<string> ExchangeMethods = new(StringComparer.Ordinal) { "exchangedeclare", "exchangedeclareasync", "exchange_declare", "assertexchange" };
    private static readonly HashSet<string> BindMethods = new(StringComparer.Ordinal) { "queuebind", "queuebindasync", "queue_bind", "bindqueue" };

    private static void Declarations(string file, string content, LogStatementScanner.Language language, Result result)
    {
        var lines = content.Split('\n');
        var ruby = language == LogStatementScanner.Language.Ruby && content.Contains("unny", StringComparison.Ordinal);
        foreach (var call in LogStatementScanner.FindCalls(content, language, (receiver, method) => receiver.Length > 0))
        {
            var method = call.Method.ToLowerInvariant();
            if (ExchangeMethods.Contains(method)) { result.Exchanges++; continue; }
            if (BindMethods.Contains(method)) { result.Bindings++; continue; }
            var rubyQueue = ruby && method == "queue" && IsChannel(call.Receiver);
            if (!QueueMethods.Contains(method) && !rubyQueue) continue;
            var arguments = SplitArguments(call.Arguments);
            // php-amqplib: queue_declare($queue, $passive, ...) com passive=true só confere a existência.
            if (language == LogStatementScanner.Language.Php && arguments.Count > 1 && IsTrue(arguments[1])) continue;
            AddQueue(file, lines, call.Line, language.ToString().ToLowerInvariant(), call.Arguments, arguments, language, result);
        }
        if (language is LogStatementScanner.Language.Java or LogStatementScanner.Language.Kotlin)
        {
            var code = LogStatementScanner.StripComments(content, language);
            foreach (Match match in SpringQueue().Matches(code))
            {
                var open = match.Index + match.Length - 1;
                var close = LogStatementScanner.ClosingParen(code, open);
                if (close < 0) continue;
                var text = code[(open + 1)..close];
                // QueueBuilder: a cadeia segue até build()/';' e carrega deadLetterExchange()/quorum()/exclusive().
                if (match.Value.StartsWith("QueueBuilder", StringComparison.Ordinal))
                {
                    var stop = code.IndexOf(';', close);
                    var build = code.IndexOf(".build()", close, StringComparison.Ordinal);
                    var end = new[] { stop, build < 0 ? -1 : build + 8 }.Where(position => position > 0).DefaultIfEmpty(Math.Min(code.Length, close + 600)).Min();
                    text = code[(open + 1)..Math.Min(end, close + 1200)];
                }
                AddQueue(file, lines, LineAt(code, match.Index), "spring", text, SplitArguments(code[(open + 1)..close]), language, result);
            }
            result.Exchanges += SpringExchange().Matches(code).Count;
            result.Bindings += SpringBinding().Matches(code).Count;
        }
    }

    private static void AddQueue(string file, string[] lines, int line, string source, string text, List<string> arguments, LogStatementScanner.Language language, Result result)
    {
        string name; var dynamic = false;
        if (NamedQueue().Match(text) is { Success: true } named) name = named.Groups["name"].Value;
        else if (arguments.Count > 0 && StringLiteral().Match(arguments[0]) is { Success: true } literal) name = literal.Groups["value"].Value;
        else { name = arguments.Count > 0 ? Clip(arguments[0].Trim(), 60) : ""; dynamic = arguments.Count > 0; }
        var context = ArgumentContext(lines, line, arguments) + "\n" + text;
        var temporary = name.Length == 0 && !dynamic || name.StartsWith("amq.", StringComparison.Ordinal) || TemporaryFlag().IsMatch(text) || PositionalTemporary(language, source, arguments);
        result.Queues.Add(new(file, line, source, name, dynamic, DeadLetterMarker().IsMatch(context), DeliveryLimitMarker().IsMatch(context), temporary));
    }

    // Argumentos passados por variável (args, $args, arguments: args): o trecho desde a última atribuição dessa variável
    // (até 30 linhas acima) até a chamada. Assim o dead-letter de uma fila vizinha não é atribuído a esta.
    private static string ArgumentContext(string[] lines, int line, List<string> arguments)
    {
        var builder = new System.Text.StringBuilder();
        foreach (var argument in arguments)
        {
            var value = StripNamed(argument);
            if (!Identifier().IsMatch(value) || value is "true" or "false" or "True" or "False" or "null" or "nil" or "None" or "nullptr") continue;
            var assignment = new Regex($@"(?<![\w$]){Regex.Escape(value)}\s*(?::[^=\n]*)?=(?![=>])");
            for (var index = line - 2; index >= 0 && index >= line - 31; index--)
                if (assignment.IsMatch(lines[index]))
                {
                    builder.Append(string.Join("\n", lines[index..(line - 1)])).Append('\n');
                    break;
                }
        }
        return builder.ToString();
    }

    // exclusive/autoDelete posicionais: C# e Java (fila, durable, exclusive, autoDelete), Go (nome, durable, autoDelete,
    // exclusive), Spring new Queue(nome, durable, exclusive, autoDelete), pika (fila, passive, durable, exclusive,
    // auto_delete) e php-amqplib (mesma ordem, com auto_delete=true por padrão). amqplib e Bunny usam opções nomeadas.
    private static bool PositionalTemporary(LogStatementScanner.Language language, string source, List<string> arguments)
    {
        if (language == LogStatementScanner.Language.Php && arguments.Count < 5) return true;
        int[] positions = language switch
        {
            LogStatementScanner.Language.Php or LogStatementScanner.Language.Python => [3, 4],
            LogStatementScanner.Language.JavaScript or LogStatementScanner.Language.Ruby => [],
            _ => [2, 3],
        };
        return positions.Any(position => position < arguments.Count && !NamedArgument().IsMatch(arguments[position]) && IsTrue(arguments[position]));
    }

    private static string StripNamed(string argument) => NamedArgument().Replace(argument, "").Trim();
    private static bool IsTrue(string argument) => StripNamed(argument) is "true" or "True";
    private static bool IsFalse(string argument) => StripNamed(argument) is "false" or "False";

    // ---------------- nack/reject com reenfileiramento ----------------

    private static void Requeues(string file, string content, LogStatementScanner.Language language, Result result)
    {
        var amqpJs = content.Contains("amqp", StringComparison.OrdinalIgnoreCase);
        var amqpGo = content.Contains("amqp091", StringComparison.Ordinal) || content.Contains("streadway/amqp", StringComparison.Ordinal);
        var bunny = content.Contains("unny", StringComparison.Ordinal);
        var phpAmqp = content.Contains("PhpAmqpLib", StringComparison.Ordinal);
        var lines = content.Split('\n');
        foreach (var call in LogStatementScanner.FindCalls(content, language, (receiver, method) => receiver.Length > 0))
        {
            var method = call.Method;
            var arguments = SplitArguments(call.Arguments);
            bool? requeue = language switch
            {
                LogStatementScanner.Language.CSharp => method.ToLowerInvariant() switch
                {
                    "basicnack" or "basicnackasync" => Flag(call.Arguments, arguments, 2, null),
                    "basicreject" or "basicrejectasync" => Flag(call.Arguments, arguments, 1, null),
                    _ => false,
                },
                LogStatementScanner.Language.Java or LogStatementScanner.Language.Kotlin => method switch
                {
                    "basicNack" => Flag(call.Arguments, arguments, 2, null),
                    "basicReject" => Flag(call.Arguments, arguments, 1, null),
                    _ => false,
                },
                LogStatementScanner.Language.Python => method switch
                {
                    "basic_nack" => Flag(call.Arguments, arguments, 2, true),
                    "basic_reject" => Flag(call.Arguments, arguments, 1, true),
                    _ => false,
                },
                LogStatementScanner.Language.JavaScript when amqpJs && IsChannel(call.Receiver) => method switch
                {
                    "nack" => Flag(call.Arguments, arguments, 2, true),
                    "reject" => Flag(call.Arguments, arguments, 1, true),
                    _ => false,
                },
                LogStatementScanner.Language.Go when amqpGo => method switch
                {
                    "Nack" => Flag(call.Arguments, arguments, 1, null),
                    "Reject" => Flag(call.Arguments, arguments, 0, null),
                    _ => false,
                },
                LogStatementScanner.Language.Ruby when bunny && IsChannel(call.Receiver) => method switch
                {
                    "nack" => Flag(call.Arguments, arguments, 2, false),
                    "reject" => Flag(call.Arguments, arguments, 1, false),
                    _ => false,
                },
                LogStatementScanner.Language.Php when phpAmqp => method switch
                {
                    "nack" => Flag(call.Arguments, arguments, 0, false),
                    "reject" => Flag(call.Arguments, arguments, 0, true),
                    _ => false,
                },
                _ => false,
            };
            if (requeue != true) continue;
            var window = string.Join("\n", lines.Skip(Math.Max(0, call.Line - 26)).Take(51));
            result.Requeues.Add(new(file, call.Line, LogStatementScanner.LastSegment(call.Receiver) + "." + method, RetryGuard().IsMatch(window)));
        }
    }

    // Valor do parâmetro requeue: nomeado (requeue: true / requeue=True), posicional ou o padrão da biblioteca.
    private static bool? Flag(string raw, List<string> arguments, int position, bool? fallback)
    {
        if (RequeueNamed().Match(raw) is { Success: true } named) return named.Groups["value"].Value.Equals("true", StringComparison.OrdinalIgnoreCase);
        var positional = arguments.Where(argument => !NamedArgument().IsMatch(argument)).ToList();
        if (position < positional.Count) return IsTrue(positional[position]) ? true : IsFalse(positional[position]) ? false : null;
        return fallback; // parâmetro omitido: vale o padrão da biblioteca
    }

    private static bool IsChannel(string receiver)
    {
        var words = PersonalDataNames.Words(LogStatementScanner.LastSegment(receiver));
        return words.Any(word => word is "channel" or "ch" or "chan" or "rabbit" or "rabbitmq" or "amqp" or "mq" or "broker" or "consumer");
    }

    // ---------------- credencial publicada ----------------

    private static readonly HashSet<string> PublishMethods = new(StringComparer.Ordinal)
    {
        "basicpublish", "basicpublishasync", "basic_publish", "publish", "publishasync", "sendtoqueue", "convertandsend", "produce", "produceasync",
        "send", "sendasync", "sendmessage", "sendmessageasync", "sendbatch", "sendbatchasync",
    };
    private static readonly HashSet<string> MessagingWords = new(StringComparer.Ordinal)
    {
        "channel", "ch", "chan", "producer", "publisher", "bus", "rabbit", "rabbitmq", "kafka", "amqp", "mq", "broker", "exchange", "topic", "queue",
        "sns", "sqs", "pubsub", "nats", "jetstream", "outbox", "jms", "stream",
    };

    private static void Publishes(string file, string content, LogStatementScanner.Language language, Result result)
    {
        foreach (var call in LogStatementScanner.FindCalls(content, language, (receiver, method) => receiver.Length > 0 && PublishMethods.Contains(method.ToLowerInvariant())
                     && PersonalDataNames.Words(LogStatementScanner.LastSegment(receiver)).Any(MessagingWords.Contains)))
        {
            var matched = new List<(string Name, string Category)>();
            foreach (var value in LogStatementScanner.Values(call.Arguments, language))
                if (PersonalDataNames.Classify(value.Member) is { Category: "credential" or "financial" } classification && !matched.Any(item => item.Name == value.Member))
                    matched.Add((value.Member, classification.Category));
            if (matched.Count == 0) continue;
            result.Publishes.Add(new(file, call.Line, LogStatementScanner.LastSegment(call.Receiver) + "." + call.Method,
                matched.Select(item => Clip(item.Name, 60)).ToArray(), matched.Select(item => item.Category).Distinct().Order(StringComparer.Ordinal).ToArray()));
        }
    }

    // ---------------- utilitários ----------------

    public static List<string> SplitArguments(string text)
    {
        var parts = new List<string>(); var depth = 0; char? quote = null; var start = 0;
        for (var index = 0; index < text.Length; index++)
        {
            var c = text[index];
            if (quote is not null) { if (c == '\\') index++; else if (c == quote) quote = null; continue; }
            if (c is '"' or '\'' or '`') quote = c;
            else if (c is '(' or '[' or '{') depth++;
            else if (c is ')' or ']' or '}') depth--;
            else if (c == ',' && depth == 0) { parts.Add(text[start..index].Trim()); start = index + 1; }
        }
        var last = text[start..].Trim();
        if (last.Length > 0 || parts.Count > 0) parts.Add(last);
        return parts;
    }

    private static int LineAt(string content, int index)
    {
        var line = 1;
        for (var position = 0; position < index && position < content.Length; position++) if (content[position] == '\n') line++;
        return line;
    }

    private static int LineOf(string content, string text)
    {
        var index = content.IndexOf(text, StringComparison.Ordinal);
        return index < 0 ? 1 : LineAt(content, index);
    }

    private static string Clip(string text, int maximum) => text.Length <= maximum ? text : text[..maximum];

    [GeneratedRegex(@"(?i)RabbitMQ\.Client|MassTransit|NServiceBus|EasyNetQ|Confluent\.Kafka|\bpika\b|\bkombu\b|\bcelery\b|\bamqplib\b|amqp-connection-manager|\bkafkajs\b|node-rdkafka|rabbitmq/amqp091-go|streadway/amqp|\bsarama\b|segmentio/kafka-go|spring-boot-starter-amqp|spring-rabbit|spring-kafka|kafka-clients|\bbunny\b|php-amqplib|PhpAmqpLib|aio-pika|aiokafka|confluent-kafka|kafka-python")] private static partial Regex Library();
    [GeneratedRegex(@"(?i)amqp|rabbit|kafka|pika|bunny|queue|publish|broker|nack|produce")] private static partial Regex Prefilter();
    [GeneratedRegex(@"(?m)^\s*loopback_users(?:\.guest)?\s*=\s*(?:false|none)\s*$|\{\s*loopback_users\s*,\s*\[\s*\]\s*\}")] private static partial Regex LoopbackOpen();
    [GeneratedRegex(@"(?m)^\s*default_user\s*=\s*guest\s*$")] private static partial Regex DefaultUserGuest();
    [GeneratedRegex(@"(?m)^\s*listeners\.ssl\.")] private static partial Regex SslListener();
    [GeneratedRegex(@"(?m)^\s*listeners\.tcp\s*=\s*none\s*$")] private static partial Regex TcpListenerNone();
    [GeneratedRegex(@"rabbitmqctl(?:\.bat)?\s+(?:-[^\s]+\s+[^\s]+\s+)*set_policy\s+(?<args>[^\r\n]+)")] private static partial Regex SetPolicy();
    [GeneratedRegex(@"'(?<q>[^']*)'|""(?<d>(?:[^""\\]|\\.)*)""|\S+")] private static partial Regex ShellToken();
    [GeneratedRegex(@"[""']?pattern[""']?\s*[:=]\s*(?<quote>[""'])(?<pattern>(?:(?!\k<quote>)[^\r\n])+)\k<quote>")] private static partial Regex PolicyPattern();
    [GeneratedRegex(@"\b(?<scheme>amqps?)://(?:(?<user>[^:@/\s'""]+)(?::(?<pass>[^@/\s'""]*))?@)?(?<host>\[[^\]]+\]|[^/:?\s'""]+)", RegexOptions.IgnoreCase)] private static partial Regex AmqpUri();
    [GeneratedRegex(@"(?i)\b(?:RABBITMQ_DEFAULT_USER|RABBITMQ_USERNAME|RABBITMQ_USER|AMQP_USER(?:NAME)?|MQ_USER(?:NAME)?|spring\.rabbitmq\.username)\b[""']?\s*[:=]\s*[""']?guest\b|\b(?:UserName|Username|user|username|login)\s*(?:=|:)\s*[""']guest[""']|\bset(?:User)?name\s*\(\s*[""']guest[""']|\bPlainCredentials\s*\(\s*[""']guest[""']")] private static partial Regex GuestSetting();
    [GeneratedRegex(@"(?i)rabbit|amqp|pika|ConnectionFactory|bunny|PhpAmqpLib")] private static partial Regex MessagingContext();
    [GeneratedRegex(@"(?i)security[._]protocol[""']?\s*[:=]\s*[""']?(?:sasl_)?plaintext\b|SecurityProtocol\.(?:Sasl)?Plaintext\b")] private static partial Regex KafkaPlaintext();
    [GeneratedRegex(@"\bnew\s+Queue\s*\(|\bQueueBuilder\s*\.\s*(?:durable|nonDurable)\s*\(|@Queue\s*\(")] private static partial Regex SpringQueue();
    [GeneratedRegex(@"\bnew\s+(?:Topic|Direct|Fanout|Headers)Exchange\s*\(|\bExchangeBuilder\s*\.")] private static partial Regex SpringExchange();
    [GeneratedRegex(@"\bBindingBuilder\s*\.\s*bind\s*\(")] private static partial Regex SpringBinding();
    [GeneratedRegex(@"(?:\bqueue|\bvalue|\bname)\s*[:=]\s*[@$]?[""'](?<name>[^""']*)[""']")] private static partial Regex NamedQueue();
    [GeneratedRegex(@"^\s*[@$]?[""'](?<value>[^""']*)[""']\s*$")] private static partial Regex StringLiteral();
    [GeneratedRegex(@"(?i)\bexclusive\s*[:=]\s*true\b|\bauto_?delete\s*[:=]\s*true\b|\.exclusive\(\)|\.autoDelete\(\)|exclusive\s*=\s*""true""|autoDelete\s*=\s*""true""")] private static partial Regex TemporaryFlag();
    [GeneratedRegex(@"(?i)x-dead-letter-exchange|dead_?letter_?exchange|deadLetterExchange|\.deadLetterExchange\(|withDeadLetter")] private static partial Regex DeadLetterMarker();
    [GeneratedRegex(@"(?i)x-delivery-limit|delivery_?limit|deliveryLimit|x-queue-type['""]?\s*[,:=]\s*['""]?quorum|\.quorum\(\)")] private static partial Regex DeliveryLimitMarker();
    [GeneratedRegex(@"^\s*[A-Za-z_]\w*\s*[:=](?![:=])\s*")] private static partial Regex NamedArgument();
    [GeneratedRegex(@"^\$?[A-Za-z_]\w*$")] private static partial Regex Identifier();
    [GeneratedRegex(@"(?i)\brequeue\s*[:=]\s*(?<value>true|false)\b")] private static partial Regex RequeueNamed();
    [GeneratedRegex(@"(?i)x-death|\bredelivered\b|retry_?count|\bretries\b|\battempts?\b|x-delivery-count|delivery_?count|deliveryCount|max_?retr|maxRetr|retry_?limit|retryLimit")] private static partial Regex RetryGuard();
}
