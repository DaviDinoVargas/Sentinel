using Sentinel.PluginHost.Checks;

namespace Sentinel.IntegrationTests;

// V62: grupo J (privacidade) por análise estática — classificação de nomes, chamadas de log com dado pessoal
// ou segredo (PRIV-04) e mapa/URL nos contratos (PRIV-06). Testes de unidade, sem container.
public sealed class PrivacyCheckTests
{
    [Theory]
    [InlineData("email", "contact")]
    [InlineData("userEmailAddress", "contact")]
    [InlineData("customer_phone", "contact")]
    [InlineData("password", "credential")]
    [InlineData("refreshToken", "credential")]
    [InlineData("apiKey", "credential")]
    [InlineData("secretKey", "credential")]
    [InlineData("sessionId", "credential")]
    [InlineData("cpf", "national-id")]
    [InlineData("nationalId", "national-id")]
    [InlineData("cardNumber", "financial")]
    [InlineData("dateOfBirth", "birth")]
    [InlineData("zipCode", "location")]
    [InlineData("firstName", "person-name")]
    [InlineData("diagnosis", "health")]
    [InlineData("biometricTemplate", "biometric")]
    public void Nome_que_carrega_o_valor_e_classificado(string name, string category)
        => Assert.Equal(category, PersonalDataNames.Classify(name)?.Category);

    [Theory]
    [InlineData("passwordLength")]
    [InlineData("emailVerified")]
    [InlineData("tokenExpiry")]
    [InlineData("isEmailValid")]
    [InlineData("hasPassword")]
    [InlineData("healthCheck")]
    [InlineData("maskEmail")]
    [InlineData("tokenType")]
    [InlineData("emailTemplate")]
    [InlineData("pinned")]
    [InlineData("zip")]
    [InlineData("catalog")]
    [InlineData("userId")]
    public void Metadado_predicado_ou_termo_ambiguo_nao_e_dado_pessoal(string name)
        => Assert.Null(PersonalDataNames.Classify(name));

    [Theory]
    [InlineData("src/Api/Auth.cs", "_logger.LogInformation(\"Login de {Email}\", user.Email);", "Email")]
    [InlineData("src/Api/Auth.cs", "Log.Warning($\"Senha recebida: {request.Password}\");", "Password")]
    [InlineData("app/auth.ts", "console.log(`token=${session.refreshToken}`);", "refreshToken")]
    [InlineData("app/auth.py", "logger.info(f\"cpf {cliente.cpf}\")", "cpf")]
    [InlineData("app/auth.py", "logging.warning(\"user %s\", user.email)", "email")]
    [InlineData("svc/Auth.java", "LOGGER.info(\"phone {}\", customer.getPhone());", "getPhone")]
    [InlineData("svc/Auth.kt", "log.info(\"email=$email\")", "email")]
    [InlineData("pkg/auth.go", "log.Printf(\"password %s\", password)", "password")]
    [InlineData("app/models/user.rb", "Rails.logger.info(\"cartao #{card_number}\")", "card_number")]
    [InlineData("src/Auth.php", "$this->logger->info(\"login $email\");", "email")]
    public void Chamada_de_log_com_valor_pessoal_e_achada_em_cada_linguagem(string path, string line, string name)
    {
        var finding = Assert.Single(PrivacyCheck.ScanLogs(path, "// header\n" + line + "\n"));
        Assert.Contains(name, finding.Names);
        Assert.Equal(2, finding.Line);
    }

    [Theory]
    [InlineData("src/Api/Auth.cs", "_logger.LogInformation(\"Login de {Email}\", Mask(user.Email));")]
    [InlineData("src/Api/Auth.cs", "_logger.LogInformation(\"Tamanho {Length}\", request.Password.Length);")]
    [InlineData("src/Api/Auth.cs", "_logger.LogInformation(\"Campo email obrigatorio\");")]
    [InlineData("src/Api/Auth.cs", "// _logger.LogInformation(\"{Email}\", user.Email);")]
    [InlineData("app/auth.ts", "console.log(`hash=${sha256(user.password)}`);")]
    [InlineData("app/auth.ts", "catalog.info(user.email);")]
    [InlineData("app/auth.py", "print(user.email)")]
    [InlineData("app/auth.py", "logger.info(\"user %s\", user.id)  # email omitido")]
    public void Log_mascarado_metadado_texto_literal_comentario_ou_nao_logger_nao_e_achado(string path, string line)
        => Assert.Empty(PrivacyCheck.ScanLogs(path, line + "\n"));

    [Theory]
    [InlineData("tests/AuthTests.cs", true)]
    [InlineData("src/__tests__/auth.ts", true)]
    [InlineData("src/auth.spec.ts", true)]
    [InlineData("app/test_auth.py", true)]
    [InlineData("examples/demo.go", true)]
    [InlineData("src/Api/AuthController.cs", false)]
    [InlineData("app/services/auth.py", false)]
    public void Codigo_de_teste_e_exemplo_fica_fora(string path, bool excluded)
        => Assert.Equal(excluded, PrivacyCheck.IsNonProductionPath(path));

    [Fact]
    public void Contrato_mapeia_categorias_e_separa_o_que_vai_na_url()
    {
        ApiOperationDetail Operation(string method, string path, ApiParameter[] parameters, ApiField[]? fields = null) =>
            new("openapi.yaml", "3.0", method, path, "Bearer", false, null, [], parameters, fields is null ? null : new ApiBody(["application/json"], true, fields, false), ["200"]);
        var items = PrivacyCheck.Classify(
        [
            Operation("GET", "/users", [new("email", "query", false, "string", null, null)]),
            Operation("GET", "/users/{cpf}", [new("cpf", "path", true, "string", null, null)]),
            Operation("POST", "/users", [], [new("contact", "string", true, "email", false, null), new("secret_answer", "string", false, "password", false, null), new("id", "string", false, null, true, null)]),
            Operation("GET", "/verify-email", [new("token", "query", true, "string", null, null)]),
        ]);
        Assert.Contains(items, item => item is { Location: "query", Name: "email", Category: "contact" });
        Assert.Contains(items, item => item is { Location: "path", Name: "cpf", Category: "national-id", Special: true });
        Assert.Contains(items, item => item is { Location: "body", Name: "contact", Category: "contact" });
        Assert.Contains(items, item => item is { Location: "body", Name: "secret_answer", Category: "credential" });
        Assert.DoesNotContain(items, item => item.Name == "id");
        Assert.True(PrivacyCheck.IsOneTimeLink("/verify-email"));
        Assert.False(PrivacyCheck.IsOneTimeLink("/users"));
    }
}
