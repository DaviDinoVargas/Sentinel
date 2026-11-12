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

// AUTH-SES-03-GLOBAL: duas sessões independentes da mesma identidade, logout global pela iniciadora,
// reapresentação das duas e controle novo. Nenhum token, identidade ou senha pode sair do host.
public sealed class SessionGlobalLogoutTests
{
    private const string PluginId = "sentinel.lab.session-global-logout";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };

    private static JsonLoginInput Login(SessionReferenceTarget target, string format = "none") =>
        new(new(new Uri(target.BaseUri, "login").AbsoluteUri, "email", "password", "data.token",
            GlobalLogout: new(new Uri(target.BaseUri, "logout-all").AbsoluteUri, "data.id", format)),
            "fixture@example.invalid", "private-fixture-password", ExpectedIdentity: SessionReferenceTarget.Identity);

    private static async Task<(SentinelProject Project, AuthorizedScope Scope, TargetCredentialInfo Profile, Audit Audit)> Prepare(
        HttpClient client, SessionReferenceTarget target, string format = "none")
    {
        var createdProject = await client.PostAsJsonAsync("/api/v1/projects", new CreateProjectRequest("Global logout " + Guid.NewGuid(), null, ProjectPurposes.Validation));
        createdProject.EnsureSuccessStatusCode();
        var project = (await createdProject.Content.ReadFromJsonAsync<SentinelProject>(Json))!;
        var createdScope = await client.PostAsJsonAsync($"/api/v1/projects/{project.Id}/scopes", new CreateScopeRequest(target.BaseUri.AbsoluteUri, "laboratorio", DateTimeOffset.UtcNow.AddMinutes(5),
            ScopeRules.LegacyHttp with { Methods = ["GET", "POST"] }));
        createdScope.EnsureSuccessStatusCode();
        var scope = (await createdScope.Content.ReadFromJsonAsync<AuthorizedScope>(Json))!;
        var createdCredential = await client.PostAsJsonAsync($"/api/v1/projects/{project.Id}/target-credentials",
            new CreateTargetCredential(scope.Id, "Session", "Reader", "Synthetic", "", DateTimeOffset.UtcNow.AddMinutes(4), "JsonLogin", Login(target, format)));
        createdCredential.EnsureSuccessStatusCode();
        var profile = (await createdCredential.Content.ReadFromJsonAsync<TargetCredentialInfo>(Json))!;
        var response = await client.PostAsJsonAsync($"/api/v1/projects/{project.Id}/audits", new RequestAuditRequest(new Uri(target.BaseUri, "identity").AbsoluteUri,
            "authenticated-lab", true, profile.Id, "allow", false, DataOrigins.Synthetic, AdditionalPlugins: [PluginId]));
        response.EnsureSuccessStatusCode();
        return (project, scope, profile, (await response.Content.ReadFromJsonAsync<Audit>(Json))!);
    }

    [Theory]
    [InlineData("global-secure", "Passed")]
    [InlineData("global-other-survives", "Failed")]
    public async Task Worker_e_container_publicam_logout_global_sem_receber_identidade_ou_tokens(string scenario, string expected)
    {
        using var target = new SessionReferenceTarget(scenario);
        using var directory = new TestPluginDirectory(PluginId);
        using var host = new SentinelApiFactory { PluginMode = "container", PluginDirectory = directory.Root,
            PluginImage = Environment.GetEnvironmentVariable("SENTINEL_TEST_PLUGIN_IMAGE") ?? throw new InvalidOperationException("Real image required.") };
        using var client = host.CreateClient();
        var (_, _, _, audit) = await Prepare(client, target, "empty-json");
        var deadline = DateTimeOffset.UtcNow.AddMinutes(2);
        while (!AuditStates.IsTerminal(audit.State) && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(250);
            audit = (await client.GetFromJsonAsync<Audit>($"/api/v1/audits/{audit.Id}", Json))!;
        }
        Assert.True(audit.State == AuditState.Completed, $"{audit.State}: {audit.PolicyReason}");
        var check = Assert.Single(audit.Controls);
        Assert.Equal("AUTH-SES-03-GLOBAL", check.ControlId);
        Assert.Equal(expected, check.State);
        var exported = JsonSerializer.Serialize(audit, Json);
        Assert.DoesNotContain(SessionReferenceTarget.Identity, exported);
        Assert.DoesNotContain("private-fixture-password", exported);
        Assert.DoesNotContain(target.LastToken!, exported);
        Assert.Equal(3, target.Logins);
        Assert.Equal(2, target.GlobalLogouts);
        using var db = host.Services.GetRequiredService<IDbContextFactory<SentinelDbContext>>().CreateDbContext();
        Assert.Equal(3, await db.ExecutionEvents.CountAsync(e => e.AuditId == audit.Id && e.Kind == "LoginGranted"));
        Assert.Equal(2, await db.ExecutionEvents.CountAsync(e => e.AuditId == audit.Id && e.Kind == "WriteGranted"));
    }

    [Theory]
    [InlineData("global-secure", "AllSessionsDenied", "Passed", 3, 2)]
    [InlineData("global-other-survives", "SessionStillAccepted", "Failed", 3, 2)]
    [InlineData("global-initiator-survives", "SessionStillAccepted", "Failed", 3, 2)]
    [InlineData("public", "AnonymousNotDenied", "Inconclusive", 0, 0)]
    [InlineData("wrong-identity", "IdentityNotVerified", "Inconclusive", 1, 0)]
    [InlineData("duplicate", "IdentityNotVerified", "Inconclusive", 1, 0)]
    [InlineData("truncated", "IdentityNotVerified", "Inconclusive", 1, 0)]
    [InlineData("global-same-token", "SecondSessionNotIndependent", "Inconclusive", 2, 0)]
    [InlineData("global-denied", "GlobalLogoutNotAcknowledged", "Inconclusive", 2, 1)]
    [InlineData("global-outage", "FreshControlUnavailable", "Inconclusive", 2, 1)]
    [InlineData("cancelled", "AnonymousNotDenied", "Inconclusive", 0, 0)]
    [InlineData("revoked", "ConfigurationOrCredentialUnavailable", "Inconclusive", 0, 0)]
    public async Task Workflow_real_prova_encerramento_de_todas_as_sessoes_sem_exportar_segredos(string scenario, string code, string state, int logins, int globalLogouts)
    {
        using var target = new SessionReferenceTarget(scenario);
        using var host = new SentinelApiFactory { StartWorkers = false };
        using var client = host.CreateClient();
        var (project, scope, profile, audit) = await Prepare(client, target);
        var coordinator = host.Services.GetRequiredService<ExecutionCoordinator>();
        var lease = coordinator.TryAcquire(audit.Id, "global-logout-tests")!;
        var manifest = host.Services.GetRequiredService<PluginRegistry>().Approved.Single(p => p.Metadata.Id == PluginId);
        var request = new PluginExecutionRequest("1.0", Guid.NewGuid(), audit.Id, project.Id, scope.Id, "session-test", audit.TargetUri.AbsoluteUri, "authenticated-lab",
            DateTimeOffset.UtcNow.AddSeconds(30), DateTimeOffset.UtcNow, true, true, "allow");
        Assert.True(coordinator.BeginPlugin(lease, manifest.Metadata.Id, request.DeadlineUtc));
        using var gateway = host.Services.GetRequiredService<ScopedHttpGateway>().Open(lease, request, manifest, coordinator.Payload(audit.Id)!.Credential);
        try
        {
            if (scenario == "cancelled") coordinator.Cancel(audit.Id);
            if (scenario == "revoked") (await client.PostAsJsonAsync($"/api/v1/projects/{project.Id}/target-credentials/{profile.Id}/revoke", new { })).EnsureSuccessStatusCode();
            var observation = await gateway.EvaluateGlobalLogoutAsync(default);
            Assert.Equal(code, observation.Code);
            var schemas = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../Sentinel/Plugins/schemas"));
            Assert.True(new PluginSchemaValidator(schemas).ValidateInput(request with { GlobalLogoutObservation = observation }).IsValid);
            var result = await new SessionGlobalLogoutCheck().RunAsync(request with { GlobalLogoutObservation = observation }, default);
            Assert.Equal(state, Assert.Single(result.Checks).State);
            Assert.Equal(logins, target.Logins);
            Assert.Equal(globalLogouts, target.GlobalLogouts);
            if (scenario == "global-secure") Assert.Equal(0, target.ActiveSessions);
            if (scenario == "global-other-survives")
            {
                Assert.True(observation.OtherReplayStatus is >= 200 and < 300 && observation.OtherReplayIdentity == true);
                Assert.Contains("outra sessão", Assert.Single(result.Checks).Summary);
            }
            if (scenario == "global-initiator-survives")
            {
                Assert.True(observation.OtherReplayStatus is 401 && observation.InitiatorReplayStatus is >= 200 and < 300);
                Assert.Contains("sessão iniciadora", Assert.Single(result.Checks).Summary);
            }
            var exported = JsonSerializer.Serialize(new { observation, result });
            Assert.DoesNotContain(SessionReferenceTarget.Identity, exported);
            Assert.DoesNotContain("private-fixture-password", exported);
            if (target.LastToken is { } token) Assert.DoesNotContain(token, exported);
            var listing = await client.GetStringAsync($"/api/v1/projects/{project.Id}/target-credentials");
            Assert.DoesNotContain(SessionReferenceTarget.Identity, listing);
            using var db = host.Services.GetRequiredService<IDbContextFactory<SentinelDbContext>>().CreateDbContext();
            // Na queda do alvo a terceira autenticação é concedida pelo orçamento, mas o alvo responde 503.
            Assert.Equal(logins + (scenario == "global-outage" ? 1 : 0), await db.ExecutionEvents.CountAsync(e => e.AuditId == audit.Id && e.Kind == "LoginGranted"));
            Assert.DoesNotContain(SessionReferenceTarget.Identity, (await db.AuditOutbox.SingleAsync(e => e.Id == audit.Id)).PayloadJson);
            if (logins == 3) Assert.False(coordinator.Permit(lease, login: true, loginAllowed: true, loginBudget: 3).Allowed);
        }
        finally { coordinator.Finish(lease, AuditState.Completed); coordinator.ReleaseStoppedChild(lease); }
    }
}
