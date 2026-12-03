using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sentinel.Contracts;
using Sentinel.Execution;
using Sentinel.PluginHost.Checks;

namespace Sentinel.IntegrationTests;

// V59: correções das causas raiz que o benchmark VAmPI expôs. Cada teste reproduz o formato real que
// escapava (spec com nome livre, lista em envelope nomeado, chave HMAC de dicionário, login/cadastro
// públicos) e um caso vizinho que precisa continuar se comportando como antes.
public sealed class BenchmarkCorrectionTests
{
    [Fact]
    public void Contrato_openapi_com_nome_livre_e_reconhecido_pelo_conteudo()
    {
        var root = Directory.CreateTempSubdirectory("sentinel-oas-").FullName;
        try
        {
            void Put(string relative, string content)
            {
                var path = Path.Combine(root, relative);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, content, new UTF8Encoding(relative.Contains("bom")));
            }
            Put("openapi_specs/openapi3.yml", "openapi: 3.0.1\ninfo:\n  title: x\n  version: '1'\npaths: {}\n");
            Put("docs/public-api.json", "{\n  \"info\": {\"title\": \"x\"},\n  \"openapi\": \"3.1.0\",\n  \"paths\": {}\n}");
            Put("legacy/bom-v2.yaml", "swagger: '2.0'\npaths: {}\n");
            Put("swagger.json", "{\"swagger\":\"2.0\",\"paths\":{}}");
            Put("docker-compose.yaml", "services:\n  api:\n    image: x\n");
            Put("package.json", "{\"name\":\"openapi\",\"version\":\"3.0.0\"}");
            Put("node_modules/lib/openapi.yaml", "openapi: 3.0.0\npaths: {}\n");
            Put("vendor/spec/api.yml", "openapi: 3.0.0\npaths: {}\n");
            Put("notes/openapi.txt", "openapi: 3.0.0\n");

            var found = SourceOpenApiCheck.FindCandidates(root).Select(f => Path.GetRelativePath(root, f).Replace('\\', '/')).ToArray();
            // Nomes convencionais primeiro, depois os reconhecidos pelo conteúdo; dependências e texto ficam fora.
            Assert.Equal(["swagger.json", "docs/public-api.json", "legacy/bom-v2.yaml", "openapi_specs/openapi3.yml"], found);
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Theory]
    [InlineData("openapi: 3.0.1\npaths: {}", true)]
    [InlineData("openapi: \"3.1.0\"\n", true)]
    [InlineData("# comentário\nswagger: '2.0'\n", true)]
    [InlineData("{\"openapi\":\"3.0.3\"}", true)]
    [InlineData("  openapi: 3.0.0", false)]            // chave aninhada, não raiz
    [InlineData("openapi: 4.0.0", false)]
    [InlineData("{\"name\":\"openapi\",\"version\":\"3.0.0\"}", false)]
    [InlineData("version: 3.0\nkind: openapi", false)]
    public void Assinatura_do_contrato_exige_chave_raiz_com_versao(string head, bool expected) =>
        Assert.Equal(expected, SourceOpenApiCheck.LooksLikeContract(head));

    [Theory]
    [InlineData("{\"users\":[{\"email\":\"a@x\",\"username\":\"name1\"},{\"username\":\"name2\"}]}", "/users/v1/{username}", "name1,name2")]
    [InlineData("{\"Books\":[{\"book_title\":\"bookTitle16\",\"user\":\"name1\"}]}", "/books/v1/{book_title}", "bookTitle16")]
    [InlineData("{\"Books\":[{\"bookTitle\":\"t1\"}]}", "/books/v1/{book_title}", "t1")]
    [InlineData("{\"total\":2,\"meta\":[{\"x\":1}],\"orders\":[{\"orderId\":\"o-1\"}]}", "/orders/{order_id}", "o-1")]
    [InlineData("{\"data\":[{\"id\":7}],\"users\":[{\"id\":9}]}", "/users/{id}", "7")]
    [InlineData("[{\"id\":\"a\"},{\"id\":\"../x\"}]", "/x/{id}", "a")]
    [InlineData("{\"items\":[{\"ID\":42}]}", "/x/{id}", "42")]
    [InlineData("{\"status\":\"ok\"}", "/x/{id}", "")]
    // V59: listagem cortada no recorte lido (não fecha como JSON) ainda entrega os registros completos do início.
    [InlineData("{\"users\":[{\"email\":\"a@x\",\"username\":\"name1\"},{\"email\":\"b@x\",\"username\":\"name2\"},{\"email\":\"c@x\",\"username\":\"aaaaaaaa", "/users/v1/{username}", "name1,name2")]
    [InlineData("{\"items\":[{\"id\":7,\"name\":\"x\"},{\"id\":8,\"na", "/x/{id}", "7,8")]
    [InlineData("{\"items\":[{\"id\":\"../etc\"},{\"name\":\"x", "/x/{id}", "")]
    public void Ids_saem_de_listas_em_envelope_pelo_nome_do_parametro(string body, string template, string expected) =>
        Assert.Equal(expected, string.Join(",", ObjectLevelAuthzCheck.ExtractIds(body, template)));

    // V59: mass assignment nunca escreve em operação que troca credencial nem manda campo de credencial em PUT/PATCH
    // (no benchmark trocou a senha da própria conta de laboratório e cegou os plugins seguintes).
    [Theory]
    [InlineData("/users/v1/{username}/password", true)]
    [InlineData("/account/change-password", true)]
    [InlineData("/users/{id}/credentials", true)]
    [InlineData("/me/mfa", true)]
    [InlineData("/auth/login", true)]
    [InlineData("/oauth2/token", true)]
    [InlineData("/users/v1/register", false)]
    [InlineData("/users/v1/{username}/email", false)]
    [InlineData("/books/v1", false)]
    [InlineData("/users/{password}", false)]
    public void Mass_assignment_nao_altera_credenciais(string path, bool alters) =>
        Assert.Equal(alters, MassAssignmentCheck.AltersCredentials(path));

    [Theory]
    [InlineData("password", true)]
    [InlineData("new_password", true)]
    [InlineData("confirmPassword", true)]
    [InlineData("api-key", true)]
    [InlineData("email", false)]
    [InlineData("username", false)]
    public void Campos_de_credencial_saem_do_corpo_de_atualizacao(string name, bool credential) =>
        Assert.Equal(credential, MassAssignmentCheck.CredentialField(name));

    private static string Sign(string alg, string key)
    {
        static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var input = B64(Encoding.UTF8.GetBytes($"{{\"alg\":\"{alg}\",\"typ\":\"JWT\"}}")) + "." + B64(Encoding.UTF8.GetBytes("{\"sub\":\"name1\",\"exp\":4102444800,\"iat\":1700000000}"));
        var keyBytes = Encoding.UTF8.GetBytes(key);
        var mac = alg switch { "HS256" => HMACSHA256.HashData(keyBytes, Encoding.ASCII.GetBytes(input)), "HS384" => HMACSHA384.HashData(keyBytes, Encoding.ASCII.GetBytes(input)), _ => HMACSHA512.HashData(keyBytes, Encoding.ASCII.GetBytes(input)) };
        return input + "." + B64(mac);
    }

    [Theory]
    [InlineData("HS256", "random")]
    [InlineData("HS256", "your-256-bit-secret")]
    [InlineData("HS384", "Secret123")]
    [InlineData("HS512", "jwt_secret2024")]
    [InlineData("HS256", "424242")]
    public void Chave_hmac_previsivel_e_reproduzida_offline_sem_sair_do_host(string alg, string key)
    {
        var verdict = JwtWeakKey.Evaluate(Sign(alg, key), alg)!;
        Assert.True(verdict.WeakKey);
        Assert.True(verdict.Complete);
        var metadata = Describe(Sign(alg, key));
        Assert.Contains("\"weakKey\":true", metadata);
        Assert.DoesNotContain(key, metadata);
    }

    [Fact]
    public void Chave_aleatoria_nao_e_reproduzida_e_nao_vira_aprovacao_de_forca()
    {
        var key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var verdict = JwtWeakKey.Evaluate(Sign("HS256", key), "HS256")!;
        Assert.False(verdict.WeakKey);
        Assert.True(verdict.Candidates > 1_000_000, $"{verdict.Candidates} candidatos");
        Assert.Null(JwtWeakKey.Evaluate(Sign("HS256", key), "RS256"));
        Assert.Null(JwtWeakKey.Evaluate(Sign("HS256", key)[..^10] + "!!!!!!!!!!", "HS256"));
    }

    private static string Describe(string token) =>
        (string)typeof(ScopedHttpGateway).Assembly.GetType("Sentinel.Execution.JwtMetadata")!
            .GetMethod("Describe", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!.Invoke(null, [token])!;

    [Theory]
    [InlineData("POST", "/users/v1/login", true)]
    [InlineData("POST", "/users/v1/register", true)]
    [InlineData("POST", "/api/auth/token", true)]
    [InlineData("POST", "/oauth2/token", true)]
    [InlineData("POST", "/account/forgot-password", true)]
    [InlineData("POST", "/auth/sign-up", true)]
    [InlineData("PUT", "/users/v1/login", false)]
    [InlineData("POST", "/users/v1/{username}/password", false)]
    [InlineData("POST", "/login/{id}", false)]
    [InlineData("POST", "/books/v1", false)]
    [InlineData("POST", "/admin/db/reset", false)]
    [InlineData("DELETE", "/users/v1/{username}", false)]
    public void Login_e_cadastro_sao_publicos_por_funcao_e_o_resto_segue_avaliado(string method, string path, bool expected) =>
        Assert.Equal(expected, ApiAuthDeclaredCheck.IsPublicByFunction(method, path));

    [Theory]
    [InlineData("{\"users\":[{\"admin\":false,\"email\":\"m@x\",\"password\":\"pass1\",\"username\":\"name1\"}]}", "password")]
    [InlineData("{\"data\":{\"client_secret\":\"x\",\"api-key\":\"k\",\"name\":\"n\"}}", "apikey,clientsecret")]
    [InlineData("{\"user\":{\"passwordHash\":\"$2b$...\",\"accessToken\":\"t\"}}", "accesstoken,passwordhash")]
    [InlineData("{\"password\":\"\",\"secret\":null,\"token\":\"redacted\"}", "")]
    [InlineData("{\"password\":\"***\",\"passwordPolicy\":{\"minLength\":8}}", "")]
    [InlineData("{\"username\":\"name1\",\"email\":\"m@x\"}", "")]
    public void Campos_de_credencial_preenchidos_sao_reconhecidos_pelo_nome(string body, string expected)
    {
        var (fields, json) = ApiAnonymousAccessCheck.CredentialFieldsIn(body);
        Assert.True(json);
        Assert.Equal(expected, string.Join(",", fields));
    }

    [Theory]
    [InlineData("openapi_specs/openapi3.yml", true)]
    [InlineData("api/contract.yaml", true)]               // reconhecido como contrato pelo conteúdo
    [InlineData("docs/setup.md", true)]
    [InlineData("README.md", true)]
    [InlineData("tests/fixtures/token.json", true)]
    [InlineData("openapi_specs/VAmPI.postman_collection.json", true)]
    [InlineData("config.py", false)]
    [InlineData("src/settings/production.yaml", false)]
    [InlineData("keys/test.pem", false)]
    [InlineData("latest/app.py", false)]
    public void Segredo_em_documentacao_ou_contrato_e_rebaixado_e_codigo_segue_alto(string file, bool documentation) =>
        Assert.Equal(documentation, SourceSecretsCheck.IsDocumentation(file, new HashSet<string> { "api/contract.yaml" }));

    [Fact]
    public async Task Ciclo_do_jwt_reporta_chave_fraca_como_auth_jwt_01_sem_mudar_o_auth_jwt_02()
    {
        // O classificador recebe só o veredito pelo cabeçalho sintético do gateway; aqui o veredito é
        // injetado direto para isolar a regra de saída.
        using var target = new MetadataEcho("{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":false,\"headerKeys\":2,\"segments\":3,\"exp\":4102444800,\"iat\":4102441200,\"nbf\":null,\"lifetimeSeconds\":3600,\"hasSignature\":true,\"aud\":true,\"iss\":true,\"sub\":true,\"claimNameCount\":5,\"weakKey\":true,\"weakKeyCandidates\":120,\"weakKeySearchComplete\":true}");
        var result = await new JwtLifecycleCheck().RunAsync(new("1.0", Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "jwt", target.Uri.AbsoluteUri, "authenticated-lab",
            DateTimeOffset.UtcNow.AddSeconds(30), DateTimeOffset.UtcNow, false, true, "allow"), default);
        Assert.Equal("Passed", Assert.Single(result.Checks, c => c.ControlId == "AUTH-JWT-02").State);
        var weak = Assert.Single(result.Checks, c => c.ControlId == "AUTH-JWT-01");
        Assert.Equal(("Failed", "High", "jwt-weak-key:hmac"), (weak.State, weak.Severity, weak.SourceRuleId));
    }

    // Servidor mínimo que devolve 200 com o cabeçalho X-Sentinel-Jwt-Metadata, simulando a resposta do relay.
    private sealed class MetadataEcho : IDisposable
    {
        private readonly System.Net.HttpListener _listener = new();
        private readonly Task _loop;
        internal Uri Uri { get; }
        internal MetadataEcho(string metadata)
        {
            using var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            probe.Start(); var port = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port; probe.Stop();
            Uri = new($"http://127.0.0.1:{port}/me");
            _listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            _listener.Start();
            _loop = Task.Run(async () =>
            {
                while (_listener.IsListening)
                {
                    System.Net.HttpListenerContext context;
                    try { context = await _listener.GetContextAsync(); }
                    catch (Exception e) when (e is System.Net.HttpListenerException or ObjectDisposedException) { break; }
                    context.Response.Headers["X-Sentinel-Jwt-Metadata"] = metadata;
                    context.Response.Close();
                }
            });
        }
        public void Dispose() { _listener.Close(); _loop.GetAwaiter().GetResult(); }
    }
}
