using Sentinel.Contracts;

namespace Sentinel.Execution;

public sealed partial class ScopedHttpGateway
{
    public sealed partial class Session
    {
        // AUTH-SES-03 (parcial), subcontrole de logout global. O host prova que existem duas sessões
        // independentes da MESMA identidade (A = iniciadora, B = outra sessão), chama o logout global com A,
        // reapresenta B e A ao recurso protegido e faz um login novo de controle para separar revogação de
        // indisponibilidade do alvo. Tokens, identidade esperada e corpos ficam no host; o plugin recebe só
        // status, booleanos e etapas. Troca de senha e desligamento pelo administrador ficam fora deste recorte.
        public async Task<GlobalLogoutObservation> EvaluateGlobalLogoutAsync(CancellationToken ct)
        {
            var steps = new List<SessionStepObservation>();
            var observation = new GlobalLogoutObservation("NotConfigured", Steps: steps);
            if (!_manifest.Spec.Capabilities.Gateway.GlobalLogoutCheck || _request.Action != "authenticated-lab" ||
                _request.ExpectedAccess != "allow" || _credential?.CredentialType != "JsonLogin") return observation;
            string? initiator = null, other = null, control = null;
            try
            {
                var material = _gateway._credentials!.Material(_request.ProjectId, _request.ScopeId, _credential);
                if (material.Login is not { Configuration.GlobalLogout: { } contract, ExpectedIdentity: { } identity } login) return observation;
                var body = contract.BodyFormat == "empty-json" ? "e30=" : null;

                // Todas as chamadas passam pelos mesmos controles de manifesto, escopo, posse, versão e orçamento.
                async Task<(HttpRelayResponse Response, bool? Identity)> Get(string step, bool anonymous = false)
                {
                    bool? matches = null;
                    var response = await SendCoreAsync(new("http-request", Guid.NewGuid(), "GET", _target.AbsoluteUri, [], Anonymous: anonymous), ct,
                        (bytes, complete, media) => { if (complete && IsJsonMedia(media)) matches = MatchesIdentity(bytes, contract.IdentityPath, identity); });
                    steps.Add(new(step, response.StatusCode, matches));
                    return (response, matches);
                }
                static bool Verified((HttpRelayResponse Response, bool? Identity) r) =>
                    r.Response.Error is null && r.Response.StatusCode is >= 200 and < 300 && r.Identity == true;
                async Task<string?> FreshLogin()
                {
                    // LoginAsync guarda a sessão em cache; zerar o estado força uma autenticação nova e contada.
                    _primaryLogin.Token = null; _primaryLogin.RefreshToken = null; _primaryLogin.Attempted = false;
                    return await LoginAsync(login, ct);
                }
                void Use(string token) { _primaryLogin.Token = token; _primaryLogin.Attempted = true; }
                async Task<HttpRelayResponse> GlobalLogout(string step)
                {
                    var response = await SendCoreAsync(new("http-request", Guid.NewGuid(), "POST", contract.Url, [], BodyBase64: body,
                        ContentType: body is null ? null : "application/json"), ct);
                    steps.Add(new(step, response.StatusCode));
                    return response;
                }

                // 1. O recurso precisa recusar acesso anônimo; senão a recusa pós-logout não prova nada.
                var anonymous = await Get("anonymous", anonymous: true);
                if (anonymous.Response.Error is not null || anonymous.Response.StatusCode is not (401 or 403))
                    return observation with { Code = "AnonymousNotDenied" };
                observation = observation with { AnonymousDenied = true };

                // 2. Sessão iniciadora (A) com a identidade esperada.
                if (!Verified(await Get("initiator-baseline"))) return observation with { Code = "IdentityNotVerified" };
                initiator = _primaryLogin.Token;
                observation = observation with { InitiatorVerified = true };

                // 3. Segunda sessão (B), autenticada de forma independente, com a mesma identidade.
                other = await FreshLogin();
                if (other is null || initiator is null) return observation with { Code = "SecondSessionUnavailable" };
                if (string.Equals(other, initiator, StringComparison.Ordinal)) return observation with { Code = "SecondSessionNotIndependent" };
                observation = observation with { SessionsIndependent = true };
                if (!Verified(await Get("other-baseline"))) return observation with { Code = "SecondSessionUnavailable" };
                observation = observation with { OtherSessionVerified = true };

                // 4. Logout global a partir da sessão A.
                Use(initiator);
                var logout = await GlobalLogout("global-logout");
                observation = observation with { Code = "GlobalLogoutNotAcknowledged", LogoutStatus = logout.StatusCode };
                if (logout.Error is not null || logout.StatusCode is < 200 or >= 300) return observation;

                // 5. Os Bearers anteriores são reapresentados deliberadamente; nunca renovados em silêncio.
                Use(other);
                var otherReplay = await Get("other-replay");
                Use(initiator);
                var initiatorReplay = await Get("initiator-replay");
                observation = observation with
                {
                    Code = "ReplayUncertain",
                    OtherReplayStatus = otherReplay.Response.StatusCode, OtherReplayIdentity = otherReplay.Identity,
                    InitiatorReplayStatus = initiatorReplay.Response.StatusCode, InitiatorReplayIdentity = initiatorReplay.Identity,
                };
                static bool Denied((HttpRelayResponse Response, bool? Identity) r) => r.Response.Error is null && r.Response.StatusCode is 401 or 403;
                var otherDenied = Denied(otherReplay); var initiatorDenied = Denied(initiatorReplay);
                var otherAccepted = Verified(otherReplay); var initiatorAccepted = Verified(initiatorReplay);
                if (!(otherDenied || otherAccepted) || !(initiatorDenied || initiatorAccepted)) return observation;

                // 6. Controle: login novo, independente de A e B, ainda acessa a identidade. Sem isso, uma recusa
                // pode ser só indisponibilidade do alvo; com isso, uma aceitação não é confundida com cache.
                control = await FreshLogin();
                if (control is null) return observation with { Code = "FreshControlUnavailable" };
                if (string.Equals(control, initiator, StringComparison.Ordinal) || string.Equals(control, other, StringComparison.Ordinal))
                    return observation with { Code = "FreshControlNotIndependent" };
                if (!Verified(await Get("fresh-control"))) return observation with { Code = "FreshControlUnavailable" };
                observation = observation with { FreshControlVerified = true };

                // 7. Limpeza: encerra também a sessão de controle (e qualquer sobrevivente) pelo mesmo contrato.
                var cleanup = await GlobalLogout("cleanup-logout");
                observation = observation with { CleanupStatus = cleanup.StatusCode };
                return observation with { Code = otherDenied && initiatorDenied ? "AllSessionsDenied" : "SessionStillAccepted" };
            }
            catch (Exception error) when (error is InvalidOperationException or ArgumentException or KeyNotFoundException or System.Security.Cryptography.CryptographicException)
            { return observation with { Code = "ConfigurationOrCredentialUnavailable" }; }
            finally
            {
                // Nenhum Bearer de teste é reaproveitado depois do workflow.
                initiator = other = control = null;
                _primaryLogin.Token = null; _primaryLogin.RefreshToken = null;
            }
        }
    }
}
