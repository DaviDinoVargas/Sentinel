using Sentinel.Contracts;
using Sentinel.Core;
using Sentinel.Execution;
using Sentinel.PluginHost.Checks;

namespace Sentinel.IntegrationTests;

public sealed class SessionGlobalLogoutContractTests
{
    private static AuthorizedScope Scope() => new(Guid.NewGuid(), Guid.NewGuid(), new("http://127.0.0.1:8080/api/"), "laboratorio", DateTimeOffset.UtcNow.AddHours(1), DateTimeOffset.UtcNow,
        Rules: ScopeRules.LegacyHttp with { Methods = ["GET", "POST"] });

    [Theory]
    [InlineData("https://outside.invalid/logout-all", "data.id", "none", "private")]
    [InlineData("http://127.0.0.1:9999/api/logout-all", "data.id", "none", "private")]
    [InlineData("http://127.0.0.1:8080/api/logout-all?all=true", "data.id", "none", "private")]
    [InlineData("http://127.0.0.1:8080/api/logout-all#all", "data.id", "none", "private")]
    [InlineData("http://user:pw@127.0.0.1:8080/api/logout-all", "data.id", "none", "private")]
    [InlineData("http://127.0.0.1:8080/api/logout-all", "data..id", "none", "private")]
    [InlineData("http://127.0.0.1:8080/api/logout-all", "data.id", "raw", "private")]
    [InlineData("http://127.0.0.1:8080/api/logout-all", "data.id", "none", "")]
    public void Contrato_de_logout_global_invalido_nao_e_cadastrado(string url, string identityPath, string format, string expected)
    {
        var input = new JsonLoginInput(new("http://127.0.0.1:8080/api/login", "email", "password", "token", GlobalLogout: new(url, identityPath, format)),
            "fixture", "secret", ExpectedIdentity: expected);
        Assert.Throws<ArgumentException>(() => TargetJsonLogin.Validate(input, Scope(), DateTimeOffset.UtcNow));
    }

    [Fact]
    public void Logout_global_precisa_de_endpoint_distinto_do_logout_da_sessao()
    {
        var same = new JsonLoginInput(new("http://127.0.0.1:8080/api/login", "email", "password", "token",
            Logout: new("http://127.0.0.1:8080/api/logout", "data.id"), GlobalLogout: new("http://127.0.0.1:8080/api/logout", "data.id")),
            "fixture", "secret", ExpectedIdentity: "private");
        Assert.Throws<ArgumentException>(() => TargetJsonLogin.Validate(same, Scope(), DateTimeOffset.UtcNow));
        var distinct = same with { Configuration = same.Configuration with { GlobalLogout = new("http://127.0.0.1:8080/api/logout-all", "data.id", "empty-json") } };
        TargetJsonLogin.Validate(distinct, Scope(), DateTimeOffset.UtcNow);
        var globalOnly = distinct with { Configuration = distinct.Configuration with { Logout = null } };
        TargetJsonLogin.Validate(globalOnly, Scope(), DateTimeOffset.UtcNow);
    }

    [Theory]
    [InlineData("default", "primary", true, false)]
    [InlineData("explicit", "none", true, false)]
    [InlineData("explicit", "primary", false, false)]
    [InlineData("explicit", "primary", true, true)]
    public void Capacidade_de_logout_global_exige_consentimento_identidade_permissao_e_manifesto_proprio(string activation, string identity, bool permission, bool combined)
    {
        var manifest = new PluginManifest();
        manifest.Spec.Activation = activation;
        manifest.Spec.Mode = "active";
        var gateway = manifest.Spec.Capabilities.Gateway;
        gateway.GlobalLogoutCheck = true;
        gateway.Identity = identity;
        gateway.ArbitraryPaths = true; gateway.LoginRequests = 3; gateway.BodyBytes = 32768; gateway.MaxRequests = 8; gateway.WriteRequests = 2;
        gateway.Methods = ["GET", "POST"];
        if (combined) { gateway.LogoutCheck = true; manifest.Spec.Permissions.Add("target.session.logout"); }
        if (permission) manifest.Spec.Permissions.Add("target.session.global-logout");
        Assert.NotNull(PluginRegistry.WriteCoherenceError(manifest));
    }

    [Theory]
    [InlineData(2, 8, 2)]
    [InlineData(3, 7, 2)]
    [InlineData(3, 8, 1)]
    public void Orcamento_de_logout_global_precisa_cobrir_tres_sessoes_e_duas_escritas(int logins, int requests, int writes)
    {
        var manifest = new PluginManifest();
        manifest.Spec.Activation = "explicit";
        manifest.Spec.Mode = "active";
        var gateway = manifest.Spec.Capabilities.Gateway;
        gateway.GlobalLogoutCheck = true; gateway.Identity = "primary"; gateway.ArbitraryPaths = true; gateway.BodyBytes = 32768;
        gateway.LoginRequests = logins; gateway.MaxRequests = requests; gateway.WriteRequests = writes; gateway.Methods = ["GET", "POST"];
        manifest.Spec.Permissions.Add("target.session.global-logout");
        Assert.NotNull(PluginRegistry.WriteCoherenceError(manifest));
    }

    private static PluginExecutionRequest Request(GlobalLogoutObservation observation, string action = "authenticated-lab") =>
        new("1.0", Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "session-test", "http://127.0.0.1:8080/api/identity", action,
            DateTimeOffset.UtcNow.AddSeconds(30), DateTimeOffset.UtcNow, true, true, "allow", GlobalLogoutObservation: observation);

    private static readonly GlobalLogoutObservation Complete = new("AllSessionsDenied", AnonymousDenied: true, InitiatorVerified: true, OtherSessionVerified: true,
        SessionsIndependent: true, LogoutStatus: 204, OtherReplayStatus: 401, OtherReplayIdentity: null, InitiatorReplayStatus: 401, InitiatorReplayIdentity: null,
        FreshControlVerified: true, CleanupStatus: 204);

    [Fact]
    public async Task Classificador_aprova_so_com_linha_de_base_completa_e_as_duas_recusas()
    {
        Assert.Equal("Passed", (await new SessionGlobalLogoutCheck().RunAsync(Request(Complete), default)).Checks.Single().State);
        var surviving = Complete with { Code = "SessionStillAccepted", OtherReplayStatus = 200, OtherReplayIdentity = true };
        var failed = (await new SessionGlobalLogoutCheck().RunAsync(Request(surviving), default)).Checks.Single();
        Assert.Equal(("Failed", "Inferred", "Medium"), (failed.State, failed.Confidence, failed.Severity));
        // Cada lacuna de linha de base impede tanto a aprovação quanto a falha.
        GlobalLogoutObservation[] gaps =
        [
            Complete with { AnonymousDenied = false }, Complete with { InitiatorVerified = false }, Complete with { OtherSessionVerified = false },
            Complete with { SessionsIndependent = false }, Complete with { LogoutStatus = 500 }, Complete with { FreshControlVerified = false },
            Complete with { OtherReplayStatus = 200 }, Complete with { Code = "ReplayUncertain" },
            surviving with { FreshControlVerified = false }, surviving with { OtherReplayIdentity = null },
        ];
        foreach (var gap in gaps)
            Assert.Equal("Inconclusive", (await new SessionGlobalLogoutCheck().RunAsync(Request(gap), default)).Checks.Single().State);
        Assert.Equal("Inconclusive", (await new SessionGlobalLogoutCheck().RunAsync(Request(Complete, "lab-active"), default)).Checks.Single().State);
    }
}
