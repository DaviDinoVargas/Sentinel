using System.Text.Json;
using Sentinel.Contracts;

namespace Sentinel.PluginHost.Checks;

// AUTH-BRUTE-01 (conta real de laboratório). Classificador fino da observação tipada do host
// (ScopedHttpGateway.EvaluateAccountLockoutAsync): nunca vê usuário, senhas, tokens nem corpos.
//   ThrottleObserved (423/429/Retry-After antes do fim da série)                → Passed (defesa observada);
//   NoThrottleObserved (série inteira recusada sem defesa e login real aceito
//     com a identidade esperada logo depois)                                    → Failed Medium, Reproduced;
//   ControlRejected (sem sinal de defesa, mas o login real foi recusado depois)  → Inconclusive (possível
//     bloqueio silencioso — ou alvo/credencial quebrados; precisa confirmação);
//   demais códigos                                                              → Inconclusive.
public sealed class AccountLockoutCheck : IIsolatedCheck
{
    private const string ControlId = "AUTH-BRUTE-01";

    public Task<PluginExecutionResult> RunAsync(PluginExecutionRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var o = request.AccountLockoutObservation ?? new AccountLockoutObservation("NotConfigured");
        var valid = request.Action == "authenticated-lab" && o.ReferenceVerified;
        string state, summary, confidence, severity;
        if (valid && o.Code == "ThrottleObserved" && o.ThrottleAttempt is > 0)
        {
            state = "Passed"; confidence = "Reproduced"; severity = "Info";
            summary = $"A conta de laboratório recebeu {(o.RetryAfterObserved ? "pedido de recuo (Retry-After)" : $"HTTP {o.ThrottleStatus}")} na {o.ThrottleAttempt}ª tentativa seguida com senha errada"
                + (o.ControlAccepted == true ? "; o login real seguiu aceito (limitação de taxa, não bloqueio da conta)." : o.ControlAccepted == false ? "; o login real foi recusado em seguida (conta bloqueada pela política do alvo)." : ".")
                + " Vale para esta conta, este ritmo e este endpoint.";
        }
        else if (valid && o.Code == "NoThrottleObserved" && o.ControlAccepted == true && o.ControlIdentity == true && o.FailedAttempts >= 10)
        {
            state = "Failed"; confidence = "Reproduced"; severity = "Medium";
            summary = $"{o.FailedAttempts} logins seguidos com senha errada para a conta de laboratório (em {o.ElapsedSeconds:0.##}s) foram recusados sem 423/429/Retry-After, e o login real foi aceito logo depois com a identidade esperada: nenhum bloqueio nem limitação de tentativas observável para a conta nesse ritmo. Adivinhação de senha online fica sem freio no endpoint de login.";
        }
        else
        {
            state = "Inconclusive"; confidence = "NotAssessed"; severity = "Info";
            summary = o.Code == "ControlRejected"
                ? $"{o.FailedAttempts} tentativas erradas sem sinal de defesa, mas o login real foi recusado em seguida: possível bloqueio silencioso da conta, ou alvo/credencial indisponíveis. Confirme antes de concluir."
                : $"Bloqueio de conta sem conclusão: {o.Code}{(o.StopReason is null ? "" : "/" + o.StopReason)}. Exige referência com identidade verificada, série completa ou defesa observada e controle final; nenhuma aprovação inferida.";
        }
        var evidence = JsonSerializer.Serialize(new
        {
            kind = "account-lockout-v1",
            observation = o,
            limitation = "Uma conta de laboratório, uma série sequencial de tentativas no ritmo do host e só sinais 423/429/Retry-After. Não cobre bloqueio por IP distribuído, CAPTCHA, atraso progressivo sem status, outras contas ou outros endpoints de autenticação (reset, MFA). Um alvo com bloqueio deixa a conta bloqueada pelo tempo da política dele.",
        });
        return Task.FromResult(new PluginExecutionResult(request.ContractVersion,
            state == "Inconclusive" ? PluginExecutionOutcome.Inconclusive : PluginExecutionOutcome.Succeeded,
            [new(ControlId, state, summary, confidence, severity, null, state == "Failed" ? "account-lockout:none-observed" : null)],
            [new(summary, evidence)], []));
    }
}
