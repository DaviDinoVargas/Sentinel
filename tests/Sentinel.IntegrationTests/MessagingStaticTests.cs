using Sentinel.PluginHost.Checks;

namespace Sentinel.IntegrationTests;

// V64: grupo N (mensageria) por análise estática — topologia, credenciais/transporte, reenfileiramento e
// credencial publicada. Testes de unidade, sem broker e sem container.
public sealed class MessagingStaticTests
{
    private static MessagingScanner.Result Scan(params (string Path, string Content)[] files)
    {
        var result = new MessagingScanner.Result();
        foreach (var (path, content) in files) MessagingScanner.ScanFile(path, content, result);
        return result;
    }

    [Fact]
    public void Definitions_le_topologia_politicas_guest_e_permissao_total()
    {
        var result = Scan(("infra/rabbitmq/definitions.json", """
            {
              "rabbit_version": "3.13.0",
              "users": [
                { "name": "guest", "password_hash": "x", "tags": ["administrator"] },
                { "name": "orders-svc", "password_hash": "y", "tags": [] }
              ],
              "permissions": [
                { "user": "orders-svc", "vhost": "/", "configure": ".*", "write": ".*", "read": ".*" }
              ],
              "policies": [
                { "vhost": "/", "name": "dlx", "pattern": "^payments\\.", "apply-to": "queues", "definition": { "dead-letter-exchange": "dlx", "delivery-limit": 5 } }
              ],
              "queues": [
                { "name": "orders", "vhost": "/", "durable": true, "auto_delete": false, "arguments": {} },
                { "name": "payments.created", "vhost": "/", "durable": true, "auto_delete": false, "arguments": {} },
                { "name": "invoices", "vhost": "/", "durable": true, "auto_delete": false, "arguments": { "x-dead-letter-exchange": "dlx" } },
                { "name": "orders.dlq", "vhost": "/", "durable": true, "auto_delete": false, "arguments": {} }
              ],
              "exchanges": [ { "name": "dlx", "vhost": "/", "type": "fanout" } ],
              "bindings": [ { "source": "dlx", "destination": "orders.dlq", "destination_type": "queue" } ]
            }
            """));
        Assert.Equal(1, result.DefinitionFiles);
        Assert.Equal(4, result.Queues.Count);
        Assert.Equal((1, 1), (result.Exchanges, result.Bindings));
        var policy = Assert.Single(result.Policies);
        Assert.True(policy.DeadLetter && policy.DeliveryLimit);
        Assert.True(result.AnyDeliveryLimit);
        Assert.Equal(["MQ-GUEST:infra/rabbitmq/definitions.json", "MQ-PERM:orders-svc@/"], result.Findings.Select(finding => finding.Key));
        Assert.Equal("Medium", result.Findings[0].Severity);
        var missing = result.Queues.Where(queue => MessagingCheck.NeedsDeadLetter(queue) && !queue.DeadLetter
            && !MessagingScanner.CoveredByPolicy(queue.Name, result.Policies, item => item.DeadLetter)).Select(queue => queue.Name);
        Assert.Equal(["orders"], missing);
    }

    [Fact]
    public void Rabbitmq_conf_reprova_guest_remoto_usuario_padrao_e_falta_de_tls()
    {
        var result = Scan(("deploy/rabbitmq.conf", "listeners.tcp.default = 5672\nloopback_users.guest = false\ndefault_user = guest\ndefault_pass = guest\n"));
        Assert.Equal(["MQ-LOOPBACK:deploy/rabbitmq.conf", "MQ-DEFAULT-USER:deploy/rabbitmq.conf", "MQ-NO-TLS-LISTENER:deploy/rabbitmq.conf"], result.Findings.Select(finding => finding.Key));
        Assert.Equal(2, result.Findings[0].Line);
        Assert.Equal("Medium", result.Findings[0].Severity);
        Assert.Empty(Scan(("deploy/rabbitmq.conf", "listeners.tcp = none\nlisteners.ssl.default = 5671\n")).Findings);
    }

    [Fact]
    public void Codigo_csharp_declara_filas_reenfileira_e_publica_credencial()
    {
        var result = Scan(("src/Orders/Worker.cs", """
            using RabbitMQ.Client;
            var factory = new ConnectionFactory { Uri = new Uri("amqp://guest:guest@rabbit.internal.corp:5672/") };
            channel.QueueDeclare("audit", true, false, false, null);
            var args = new Dictionary<string, object> { ["x-dead-letter-exchange"] = "orders.dlx" };
            channel.QueueDeclare(queue: "orders", durable: true, exclusive: false, autoDelete: false, arguments: args);
            channel.QueueDeclare("", false, true, true, null);
            channel.ExchangeDeclare("orders.dlx", ExchangeType.Fanout);
            channel.QueueBind("orders.dlq", "orders.dlx", "");
            consumer.Received += (model, ea) =>
            {
                try { Handle(ea); channel.BasicAck(ea.DeliveryTag, false); }
                catch { channel.BasicNack(ea.DeliveryTag, false, true); }
            };
            channel.BasicPublish(exchange: "", routingKey: "orders", basicProperties: null, body: Encode(user.Password));
            """));
        Assert.Contains("rabbitmq.client", result.Libraries);
        Assert.Equal(["MQ-GUEST-URI:src/Orders/Worker.cs:rabbit.internal.corp", "MQ-PLAINTEXT:src/Orders/Worker.cs:rabbit.internal.corp"], result.Findings.Select(finding => finding.Key));
        Assert.Equal("Medium", result.Findings[0].Severity);
        Assert.Equal(["audit", "orders", ""], result.Queues.Select(queue => queue.Name));
        Assert.False(result.Queues[0].DeadLetter); // o args da fila seguinte não vale para esta
        Assert.True(result.Queues[1].DeadLetter);
        Assert.True(result.Queues[2].Temporary);
        Assert.Equal((1, 1), (result.Exchanges, result.Bindings));
        var requeue = Assert.Single(result.Requeues);
        Assert.Equal((12, false), (requeue.Line, requeue.Guarded));
        var publish = Assert.Single(result.Publishes);
        Assert.Equal(["Password"], publish.Names);
    }

    [Fact]
    public void Pika_reenfileira_por_padrao_e_contador_de_tentativas_protege()
    {
        var unguarded = Scan(("app/consumer.py", """
            import pika
            channel.queue_declare(queue='emails', durable=True)
            def callback(ch, method, properties, body):
                try:
                    process(body)
                except Exception:
                    ch.basic_nack(delivery_tag=method.delivery_tag)
            """));
        Assert.Contains("pika", unguarded.Libraries);
        var queue = Assert.Single(unguarded.Queues);
        Assert.Equal(("emails", false, false), (queue.Name, queue.DeadLetter, queue.Temporary));
        Assert.False(Assert.Single(unguarded.Requeues).Guarded);

        var guarded = Scan(("app/consumer.py", """
            import pika
            def callback(ch, method, properties, body):
                if method.redelivered:
                    ch.basic_reject(delivery_tag=method.delivery_tag, requeue=False)
                    return
                ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
            """));
        Assert.True(Assert.Single(guarded.Requeues).Guarded);
    }

    [Theory]
    [InlineData("src/consumer.js", "const amqp = require('amqplib');\nchannel.nack(msg);\n", true)]
    [InlineData("src/consumer.js", "const amqp = require('amqplib');\nchannel.nack(msg, false, false);\n", false)]
    [InlineData("src/consumer.js", "const amqp = require('amqplib');\nreject(new Error('x'));\npromise.reject(err);\n", false)]
    [InlineData("cmd/worker.go", "import amqp \"github.com/rabbitmq/amqp091-go\"\nd.Nack(false, true)\n", true)]
    [InlineData("cmd/worker.go", "import amqp \"github.com/rabbitmq/amqp091-go\"\nd.Nack(false, false)\n", false)]
    [InlineData("src/Worker.php", "use PhpAmqpLib\\Message\\AMQPMessage;\n$msg->reject();\n", true)]
    [InlineData("src/Worker.php", "use PhpAmqpLib\\Message\\AMQPMessage;\n$msg->nack();\n", false)]
    [InlineData("app/worker.rb", "require 'bunny'\nch.reject(delivery_info.delivery_tag, true)\n", true)]
    [InlineData("app/worker.rb", "require 'bunny'\nch.nack(delivery_info.delivery_tag)\n", false)]
    [InlineData("src/Worker.java", "channel.basicNack(tag, false, true);\n", true)]
    [InlineData("src/Worker.cs", "await _channel.BasicRejectAsync(ea.DeliveryTag, requeue: true);\n", true)]
    [InlineData("src/Worker.cs", "await _channel.BasicRejectAsync(ea.DeliveryTag, requeue: false);\n", false)]
    public void Reenfileiramento_respeita_padrao_de_cada_biblioteca(string path, string content, bool requeues)
        => Assert.Equal(requeues, Scan((path, content)).Requeues.Count == 1);

    [Fact]
    public void Spring_amqp_le_builder_new_queue_e_temporarias()
    {
        var result = Scan(("src/main/java/RabbitConfig.java", """
            @Bean Queue orders() { return QueueBuilder.durable("orders").deadLetterExchange("orders.dlx").quorum().build(); }
            @Bean Queue audit() { return new Queue("audit", true); }
            @Bean Queue replies() { return new Queue("replies", false, true, true); }
            @Bean TopicExchange events() { return new TopicExchange("events"); }
            """));
        Assert.Equal(["orders", "audit", "replies"], result.Queues.Select(queue => queue.Name));
        var orders = Assert.Single(result.Queues, queue => queue.Name == "orders");
        Assert.True(orders.DeadLetter && orders.DeliveryLimit);
        Assert.False(Assert.Single(result.Queues, queue => queue.Name == "audit").DeadLetter);
        Assert.True(Assert.Single(result.Queues, queue => queue.Name == "replies").Temporary);
        Assert.Equal(1, result.Exchanges);
    }

    [Fact]
    public void Politicas_de_set_policy_e_terraform_cobrem_filas_pelo_padrao()
    {
        var result = Scan(
            ("scripts/setup.sh", "rabbitmqctl set_policy -p / --apply-to queues DLX \"^orders$\" '{\"dead-letter-exchange\":\"orders.dlx\"}'\n"),
            ("infra/rabbit.tf", """
                resource "rabbitmq_policy" "dlx" {
                  name  = "dlx"
                  vhost = "/"
                  policy {
                    pattern  = "^billing\\."
                    apply_to = "queues"
                    definition = {
                      "dead-letter-exchange" = "billing.dlx"
                    }
                  }
                }
                """));
        Assert.Equal(["^orders$", "^billing\\."], result.Policies.Select(policy => policy.Pattern));
        Assert.True(MessagingScanner.CoveredByPolicy("orders", result.Policies, policy => policy.DeadLetter));
        Assert.True(MessagingScanner.CoveredByPolicy("billing.events", result.Policies, policy => policy.DeadLetter));
        Assert.False(MessagingScanner.CoveredByPolicy("orders.audit", result.Policies, policy => policy.DeadLetter));
    }

    [Fact]
    public void Kafka_plaintext_guest_em_variavel_e_credencial_publicada()
    {
        var kafka = Scan(("src/main/resources/application.properties", "bootstrap.servers=kafka.prod.corp:9092\nsecurity.protocol=PLAINTEXT\n"));
        var plaintext = Assert.Single(kafka.Findings);
        Assert.Equal(("MQ-KAFKA-PLAINTEXT:src/main/resources/application.properties", 2), (plaintext.Key, plaintext.Line));

        var compose = Scan(("docker-compose.yml", "services:\n  rabbitmq:\n    environment:\n      RABBITMQ_DEFAULT_USER: guest\n"));
        Assert.Equal(("MQ-GUEST-SETTING:docker-compose.yml", 4), (Assert.Single(compose.Findings).Key, compose.Findings[0].Line));

        var local = Scan(("appsettings.Development.json", "{ \"Rabbit\": \"amqp://guest:guest@localhost:5672\" }"));
        Assert.Equal("Low", Assert.Single(local.Findings).Severity); // URI local: só credencial padrão, sem achado de TLS

        var producer = Scan(("src/Payments/Publisher.cs", """
            using Confluent.Kafka;
            await producer.ProduceAsync("payments", new Message<string, string> { Key = id, Value = JsonSerializer.Serialize(new { cardNumber = card.Number, cvv }) });
            await producer.ProduceAsync("events", message, cancellationToken);
            """));
        var publish = Assert.Single(producer.Publishes);
        Assert.Equal(["cardNumber", "cvv"], publish.Names);
        Assert.Equal(["credential", "financial"], publish.Categories);
    }

    [Theory]
    [InlineData("orders", true)]
    [InlineData("orders.dlq", false)]
    [InlineData("orders_error", false)]
    [InlineData("orders.retry.30s", false)]
    [InlineData("", false)]
    public void Fila_que_pede_dead_letter(string name, bool expected)
        => Assert.Equal(expected, MessagingCheck.NeedsDeadLetter(new("x", 1, "test", name, false, false, false, false)));
}
