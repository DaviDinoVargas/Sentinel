using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sentinel.Contracts;
using Sentinel.Core;
using Sentinel.Execution;
using Sentinel.Persistence;
using Sentinel.PluginHost.Checks;

namespace Sentinel.IntegrationTests;

// AUTH-BRUTE-01 com a conta real de laboratÃ³rio (V59): o host envia a sÃ©rie de senhas erradas, observa
// defesa e confirma com o login real. Alvo sintÃ©tico com cenÃ¡rios de limitaÃ§Ã£o, bloqueio explÃ­cito,
// bloqueio silencioso, recusa em envelope 200 e nenhuma defesa.
public sealed class AccountLockoutTests
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };
    private const int Attempts = 10;

    [Theory]
    [InlineData("uniform", "NoThrottleObserved", "Failed")]
    [InlineData("envelope-uniform", "NoThrottleObserved", "Failed")]
    [InlineData("throttle", "ThrottleObserved", "Passed")]
    [InlineData("locked", "ThrottleObserved", "Passed")]
    [InlineData("hard-lock", "ThrottleObserved", "Passed")]
    [InlineData("silent-lock", "ControlRejected", "Inconclusive")]
    [InlineData("accept", "Stopped", "Inconclusive")]
    [InlineData("reference-unverified", "ReferenceUnverified", "Inconclusive")]
    public Task Bloqueio_de_conta_distingue_limitacao_bloqueio_silencio_e_ausencia_de_defesa(string scenario, string code, string state)
        => RunAsync(scenario, code, state, false);

    [Theory]
    [InlineData("uniform", "Failed")]
    [InlineData("throttle", "Passed")]
    public Task Worker_e_container_publicam_bloqueio_de_conta_sem_credenciais_no_protocolo(string scenario, string state)
        => RunAsync(scenario, null, state, true);

    private static async Task RunAsync(string scenario, string? code, string state, bool worker)
    {
        using var target = new EnumerationReferenceTarget(scenario);
        using var directory = new TestPluginDirectory("sentinel.lab.auth-lockout");
        using var host = new SentinelApiFactory { StartWorkers = worker, PluginDirectory = directory.Root, PluginMode = worker ? "container" : "process",
            PluginImage = worker ? Environment.GetEnvironmentVariable("SENTINEL_TEST_PLUGIN_IMAGE") ?? throw new InvalidOperationException("Real image required.") : "" };
        using var client = host.CreateClient();
        var project = (await (await client.PostAsJsonAsync("/api/v1/projects", new CreateProjectRequest("Lockout " + Guid.NewGuid(), null, ProjectPurposes.Validation))).Content.ReadFromJsonAsync<SentinelProject>(Json))!;
        var scope = (await (await client.PostAsJsonAsync($"/api/v1/projects/{project.Id}/scopes", new CreateScopeRequest(target.BaseUri.AbsoluteUri, "laboratorio", DateTimeOffset.UtcNow.AddMinutes(5),
            ScopeRules.LegacyHttp with { Methods = ["GET", "POST"] }))).Content.ReadFromJsonAsync<AuthorizedScope>(Json))!;
        var login = new JsonLoginInput(new(new Uri(target.BaseUri, "login").AbsoluteUri, "email", "password", "data.token", Lockout: new("data.id", Attempts)),
            EnumerationReferenceTarget.ReferenceEmail, EnumerationReferenceTarget.ReferencePassword, ExpectedIdentity: EnumerationReferenceTarget.Identity);
        var created = await client.PostAsJsonAsync($"/api/v1/projects/{project.Id}/target-credentials", new CreateTargetCredential(scope.Id, "Lockout", "Reader", "Synthetic", "", DateTimeOffset.UtcNow.AddMinutes(4), "JsonLogin", login));
        Assert.True(created.IsSuccessStatusCode, await created.Content.ReadAsStringAsync());
        var profile = (await created.Content.ReadFromJsonAsync<TargetCredentialInfo>(Json))!;
        var response = await client.PostAsJsonAsync($"/api/v1/projects/{project.Id}/audits", new RequestAuditRequest(new Uri(target.BaseUri, "identity").AbsoluteUri, "authenticated-lab", true, profile.Id, "allow", false, DataOrigins.Synthetic,
            AdditionalPlugins: ["sentinel.lab.auth-lockout"]));
        Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync());
        var audit = (await response.Content.ReadFromJsonAsync<Audit>(Json))!;
        var secrets = new[] { EnumerationReferenceTarget.Identity, EnumerationReferenceTarget.ReferencePassword, EnumerationReferenceTarget.ReferenceEmail, "sentinel-wrong-" };
        if (worker)
        {
            var deadline = DateTimeOffset.UtcNow.AddMinutes(3);
            while (!AuditStates.IsTerminal(audit.State) && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(200);
                audit = (await client.GetFromJsonAsync<Audit>($"/api/v1/audits/{audit.Id}", Json))!;
            }
            Assert.True(audit.State == AuditState.Completed, $"{audit.State}: {audit.PolicyReason}");
            Assert.Equal(state, Assert.Single(audit.Controls, c => c.ControlId == "AUTH-BRUTE-01").State);
            var exportedWorker = JsonSerializer.Serialize(audit, Json);
            foreach (var secret in secrets) Assert.DoesNotContain(secret, exportedWorker);
            return;
        }
        var coordinator = host.Services.GetRequiredService<ExecutionCoordinator>();
        var lease = coordinator.TryAcquire(audit.Id, "lockout-tests")!;
        var registry = host.Services.GetRequiredService<PluginRegistry>();
        Assert.Empty(registry.RejectedManifestErrors);
        var manifest = registry.Approved.Single(p => p.Metadata.Id == "sentinel.lab.auth-lockout");
        var request = new PluginExecutionRequest("1.0", Guid.NewGuid(), audit.Id, project.Id, scope.Id, "lockout-test", audit.TargetUri.AbsoluteUri, "authenticated-lab", DateTimeOffset.UtcNow.AddSeconds(60), DateTimeOffset.UtcNow, true, true, "allow");
        Assert.True(coordinator.BeginPlugin(lease, manifest.Metadata.Id, request.DeadlineUtc));
        using var gateway = host.Services.GetRequiredService<ScopedHttpGateway>().Open(lease, request, manifest, coordinator.Payload(audit.Id)!.Credential);
        try
        {
            var observation = await gateway.EvaluateAccountLockoutAsync(default);
            Assert.Equal(code, observation.Code);
            var schemas = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../Sentinel/Plugins/schemas"));
            Assert.True(new PluginSchemaValidator(schemas).ValidateInput(request with { AccountLockoutObservation = observation }).IsValid);
            var result = await new AccountLockoutCheck().RunAsync(request with { AccountLockoutObservation = observation }, default);
            Assert.Equal(state, Assert.Single(result.Checks, c => c.ControlId == "AUTH-BRUTE-01").State);
            switch (scenario)
            {
                case "uniform" or "envelope-uniform":
                    Assert.Equal(Attempts, observation.FailedAttempts);
                    Assert.Equal(Attempts, target.ProbeAttempts);
                    Assert.Equal(2, target.SuccessfulLogins); // referÃªncia + controle
                    Assert.True(observation is { ControlAccepted: true, ControlIdentity: true });
                    break;
                case "throttle":
                    Assert.Equal((6, 429, true), (observation.ThrottleAttempt, observation.ThrottleStatus, observation.ControlAccepted));
                    break;
                case "locked":
                    Assert.Equal((3, 423), (observation.ThrottleAttempt, observation.ThrottleStatus));
                    break;
                case "hard-lock":
                    Assert.Equal((6, 423, false), (observation.ThrottleAttempt, observation.ThrottleStatus, observation.ControlAccepted));
                    break;
                case "silent-lock":
                    Assert.Equal(Attempts, observation.FailedAttempts);
                    Assert.False(observation.ControlAccepted);
                    break;
            }
            var exported = JsonSerializer.Serialize(new { request = request with { AccountLockoutObservation = observation }, result });
            using var db = host.Services.GetRequiredService<IDbContextFactory<SentinelDbContext>>().CreateDbContext();
            var persisted = (await db.AuditOutbox.SingleAsync(e => e.Id == audit.Id)).PayloadJson;
            foreach (var secret in secrets)
            {
                Assert.DoesNotContain(secret, exported);
                Assert.DoesNotContain(secret, persisted);
            }
        }
        finally { coordinator.Finish(lease, AuditState.Completed); coordinator.ReleaseStoppedChild(lease); }
    }
}

public sealed class AccountLockoutContractTests
{
    private static AuthorizedScope Scope() => new(Guid.NewGuid(), Guid.NewGuid(), new("http://127.0.0.1:8080/api/"), "laboratorio", DateTimeOffset.UtcNow.AddHours(1), DateTimeOffset.UtcNow,
        Rules: ScopeRules.LegacyHttp with { Methods = ["GET", "POST"] });

    [Theory]
    [InlineData("data.id", 9, "private")]
    [InlineData("data.id", 201, "private")]
    [InlineData("data..id", 30, "private")]
    [InlineData("", 30, "private")]
    [InlineData("data.id", 30, "")]
    public void Contrato_de_bloqueio_invalido_nao_e_cadastrado(string identityPath, int attempts, string expected)
    {
        var input = new JsonLoginInput(new("http://127.0.0.1:8080/api/login", "email", "password", "token", Lockout: new(identityPath, attempts)),
            "fixture", "secret", ExpectedIdentity: expected);
        Assert.Throws<ArgumentException>(() => TargetJsonLogin.Validate(input, Scope(), DateTimeOffset.UtcNow));
    }

    [Fact]
    public void Contrato_de_bloqueio_valido_dispensa_senha_sintetica_configurada()
    {
        var input = new JsonLoginInput(new("http://127.0.0.1:8080/api/login", "email", "password", "token", Lockout: new("data.id")),
            "fixture", "secret", ExpectedIdentity: "private");
        TargetJsonLogin.Validate(input, Scope(), DateTimeOffset.UtcNow);
    }

    private static PluginManifest Manifest(Action<PluginManifestGateway>? change = null, string activation = "explicit", bool permission = true)
    {
        var manifest = new PluginManifest();
        manifest.Spec.Activation = activation;
        manifest.Spec.Mode = "active";
        var gateway = manifest.Spec.Capabilities.Gateway;
        gateway.AccountLockoutCheck = true; gateway.Identity = "primary"; gateway.LoginRequests = 32; gateway.BodyBytes = 32768; gateway.MaxRequests = 4;
        if (permission) manifest.Spec.Permissions.Add("target.auth.account-lockout");
        change?.Invoke(gateway);
        return manifest;
    }

    [Fact]
    public void Capacidade_de_bloqueio_exige_consentimento_identidade_permissao_orcamento_e_manifesto_proprio()
    {
        Assert.Null(PluginRegistry.WriteCoherenceError(Manifest()));
        Assert.NotNull(PluginRegistry.WriteCoherenceError(Manifest(activation: "default")));
        Assert.NotNull(PluginRegistry.WriteCoherenceError(Manifest(permission: false)));
        Assert.NotNull(PluginRegistry.WriteCoherenceError(Manifest(g => g.Identity = "dual")));
        Assert.NotNull(PluginRegistry.WriteCoherenceError(Manifest(g => g.LoginRequests = 11)));
        Assert.NotNull(PluginRegistry.WriteCoherenceError(Manifest(g => g.LoginRequests = 203)));
        Assert.NotNull(PluginRegistry.WriteCoherenceError(Manifest(g => g.MaxRequests = 2)));
        Assert.NotNull(PluginRegistry.WriteCoherenceError(Manifest(g => g.EnumerationCheck = true)));
        // Só a série de bloqueio passa do teto comum de 10 autenticações por plugin.
        var enumeration = new PluginManifest();
        enumeration.Spec.Activation = "explicit"; enumeration.Spec.Mode = "active";
        enumeration.Spec.Capabilities.Gateway.EnumerationCheck = true; enumeration.Spec.Capabilities.Gateway.Identity = "primary";
        enumeration.Spec.Capabilities.Gateway.BodyBytes = 32768; enumeration.Spec.Capabilities.Gateway.MaxRequests = 8;
        enumeration.Spec.Permissions.Add("target.auth.enumeration");
        enumeration.Spec.Capabilities.Gateway.LoginRequests = 10;
        Assert.Null(PluginRegistry.WriteCoherenceError(enumeration));
        enumeration.Spec.Capabilities.Gateway.LoginRequests = 11;
        Assert.Contains("loginRequests", PluginRegistry.WriteCoherenceError(enumeration));
        var stray = new PluginManifest();
        stray.Spec.Permissions.Add("target.auth.account-lockout");
        Assert.NotNull(PluginRegistry.WriteCoherenceError(stray));
    }

    private static PluginExecutionRequest Request(AccountLockoutObservation observation, string action = "authenticated-lab") =>
        new("1.0", Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "lockout-test", "http://127.0.0.1:8080/api/identity", action,
            DateTimeOffset.UtcNow.AddSeconds(30), DateTimeOffset.UtcNow, true, true, "allow", AccountLockoutObservation: observation);

    private static readonly AccountLockoutObservation NoDefense = new("NoThrottleObserved", ReferenceVerified: true, PlannedAttempts: 30, FailedAttempts: 30,
        ControlAccepted: true, ControlIdentity: true, ElapsedSeconds: 1.5, DistinctFailureStatuses: [401]);

    [Fact]
    public async Task Classificador_so_reprova_com_serie_completa_e_controle_com_identidade()
    {
        var failed = (await new AccountLockoutCheck().RunAsync(Request(NoDefense), default)).Checks.Single();
        Assert.Equal(("Failed", "Reproduced", "Medium"), (failed.State, failed.Confidence, failed.Severity));
        var throttled = new AccountLockoutObservation("ThrottleObserved", ReferenceVerified: true, PlannedAttempts: 30, FailedAttempts: 5, ThrottleAttempt: 6, ThrottleStatus: 429, ControlAccepted: true, ControlIdentity: true);
        Assert.Equal("Passed", (await new AccountLockoutCheck().RunAsync(Request(throttled), default)).Checks.Single().State);
        AccountLockoutObservation[] gaps =
        [
            NoDefense with { ReferenceVerified = false }, NoDefense with { ControlIdentity = false }, NoDefense with { ControlAccepted = false },
            NoDefense with { FailedAttempts = 9 }, NoDefense with { Code = "ControlRejected" }, NoDefense with { Code = "Stopped", StopReason = "UnexpectedAccept" },
            throttled with { ReferenceVerified = false }, throttled with { ThrottleAttempt = null },
        ];
        foreach (var gap in gaps)
            Assert.Equal("Inconclusive", (await new AccountLockoutCheck().RunAsync(Request(gap), default)).Checks.Single().State);
        Assert.Equal("Inconclusive", (await new AccountLockoutCheck().RunAsync(Request(NoDefense, "lab-active"), default)).Checks.Single().State);
    }
}

