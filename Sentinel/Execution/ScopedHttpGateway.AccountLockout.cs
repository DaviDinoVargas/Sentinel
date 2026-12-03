using System.Diagnostics;
using System.Security.Cryptography;
using Sentinel.Contracts;

namespace Sentinel.Execution;

public sealed partial class ScopedHttpGateway
{
    public sealed partial class Session
    {
        // AUTH-BRUTE-01 (conta real de laboratório). O plugin sintético (auth-brute) só prova bloqueio de um
        // usuário inexistente; aqui o host usa a conta de laboratório configurada:
        //   1. referência: o token do login real mapeia para a identidade esperada no recurso protegido;
        //   2. N logins seguidos com senha aleatória errada para o MESMO usuário (geradas aqui, descartadas);
        //      423/429/Retry-After interrompem na hora (defesa observada);
        //   3. controle: login real de novo e identidade conferida — a conta seguiu utilizável?
        // Sem defesa em N tentativas e controle aceito → nenhuma limitação observável para a conta nesse ritmo.
        // Só contagens, status, tempo e booleanos saem; usuário, senhas, tokens e corpos nunca.
        public async Task<AccountLockoutObservation> EvaluateAccountLockoutAsync(CancellationToken ct)
        {
            var observation = new AccountLockoutObservation("NotConfigured");
            if (!_manifest.Spec.Capabilities.Gateway.AccountLockoutCheck || _request.Action != "authenticated-lab" ||
                _request.ExpectedAccess != "allow" || _credential?.CredentialType != "JsonLogin") return observation;
            try
            {
                var material = _gateway._credentials!.Material(_request.ProjectId, _request.ScopeId, _credential);
                if (material.Login is not { Configuration.Lockout: { } contract, ExpectedIdentity: { } identity } login) return observation;
                // Login de referência + controle consomem duas autenticações do orçamento do manifesto.
                var planned = Math.Min(contract.Attempts, Math.Max(0, _manifest.Spec.Capabilities.Gateway.LoginRequests - 2));
                observation = observation with { PlannedAttempts = planned };
                if (planned < 10) return observation with { Code = "ConfigurationOrCredentialUnavailable" };

                bool? referenceIdentity = null;
                var reference = await SendCoreAsync(new("http-request", Guid.NewGuid(), "GET", _target.AbsoluteUri, []), ct,
                    (bytes, complete, media) => { if (complete && IsJsonMedia(media)) referenceIdentity = MatchesIdentity(bytes, contract.IdentityPath, identity); });
                if (reference.Error is not null || reference.StatusCode is < 200 or >= 300 || referenceIdentity != true)
                    return observation with { Code = "ReferenceUnverified" };
                observation = observation with { ReferenceVerified = true };

                // Login real com cache zerado (LoginAsync guarda o token) e identidade conferida no recurso.
                // null = transporte/orçamento; (false, null) = login recusado; (true, identidade) = aceito.
                async Task<(bool Accepted, bool? Identity)?> ControlAsync()
                {
                    _primaryLogin.Token = null; _primaryLogin.RefreshToken = null; _primaryLogin.Attempted = false;
                    if (await LoginAsync(login, ct) is null) return (false, null);
                    bool? matches = null;
                    var get = await SendCoreAsync(new("http-request", Guid.NewGuid(), "GET", _target.AbsoluteUri, []), ct,
                        (bytes, complete, media) => { if (complete && IsJsonMedia(media)) matches = MatchesIdentity(bytes, contract.IdentityPath, identity); });
                    if (get.Error is not null && get.StatusCode == 0) return null;
                    return (true, get.StatusCode is >= 200 and < 300 ? matches : false);
                }

                var statuses = new SortedSet<int>();
                var clock = Stopwatch.StartNew();
                double Elapsed() => Math.Round(clock.Elapsed.TotalSeconds, 2);
                for (var attempt = 1; attempt <= planned; attempt++)
                {
                    var wrong = "sentinel-wrong-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
                    var reply = await AttemptLoginAsync(login, login.Username, wrong, "error", "lockout", ct, requireErrorField: false, trail: "LockoutProbe");
                    if (reply.Stop && reply.StopReason == "RateLimitedOrLocked")
                    {
                        // 423/429 é recusa explícita; outro status com Retry-After é pedido de recuo.
                        var throttled = observation with
                        {
                            Code = "ThrottleObserved", FailedAttempts = attempt - 1, ThrottleAttempt = attempt, ThrottleStatus = reply.Status,
                            RetryAfterObserved = reply.Status is not (423 or 429), ElapsedSeconds = Elapsed(), DistinctFailureStatuses = statuses.ToArray(),
                        };
                        var afterThrottle = await ControlAsync();
                        return throttled with { ControlAccepted = afterThrottle?.Accepted, ControlIdentity = afterThrottle?.Identity };
                    }
                    if (reply.Stop)
                        return observation with { Code = "Stopped", StopReason = reply.StopReason, FailedAttempts = attempt - 1, DistinctFailureStatuses = statuses.ToArray(), ElapsedSeconds = Elapsed() };
                    statuses.Add(reply.Status);
                }
                observation = observation with { FailedAttempts = planned, ElapsedSeconds = Elapsed(), DistinctFailureStatuses = statuses.ToArray() };

                var control = await ControlAsync();
                if (control is null) return observation with { Code = "Stopped", StopReason = "ControlTransportOrBudget" };
                return observation with
                {
                    Code = control.Value.Accepted && control.Value.Identity == true ? "NoThrottleObserved" : "ControlRejected",
                    ControlAccepted = control.Value.Accepted, ControlIdentity = control.Value.Identity,
                };
            }
            catch (Exception error) when (error is InvalidOperationException or ArgumentException or KeyNotFoundException or CryptographicException)
            { return observation with { Code = "ConfigurationOrCredentialUnavailable" }; }
        }
    }
}
