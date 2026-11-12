using System.Text.Json;
using Sentinel.Contracts;

namespace Sentinel.PluginHost.Checks;

// AUTH-SES-03 (parcial), subcontrole de logout global. Classificador fino sobre a observação tipada do
// host: nunca vê tokens, identidade esperada ou corpos. Exige recusa anônima, duas sessões independentes
// verificadas, logout global reconhecido e controle novo válido antes de qualquer conclusão.
public sealed class SessionGlobalLogoutCheck : IIsolatedCheck
{
    public Task<PluginExecutionResult> RunAsync(PluginExecutionRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var o = request.GlobalLogoutObservation ?? new GlobalLogoutObservation("NotConfigured");
        var baseline = request.Action == "authenticated-lab" && o.AnonymousDenied && o.InitiatorVerified && o.OtherSessionVerified &&
            o.SessionsIndependent && o.LogoutStatus is >= 200 and < 300 && o.FreshControlVerified;
        var passed = baseline && o.Code == "AllSessionsDenied" && o.OtherReplayStatus is 401 or 403 && o.InitiatorReplayStatus is 401 or 403;
        var otherSurvived = o.OtherReplayStatus is >= 200 and < 300 && o.OtherReplayIdentity == true;
        var initiatorSurvived = o.InitiatorReplayStatus is >= 200 and < 300 && o.InitiatorReplayIdentity == true;
        var failed = baseline && o.Code == "SessionStillAccepted" && (otherSurvived || initiatorSurvived);
        var state = passed ? "Passed" : failed ? "Failed" : "Inconclusive";
        var summary = passed
            ? "Logout global encerrou as duas sessões independentes da mesma identidade (outra sessão e sessão iniciadora recusadas), com recusa anônima e controle de sessão nova válidos. Recorte: contrato de logout global configurado e Bearer."
            : failed
                ? (otherSurvived
                    ? "Após resposta de sucesso do logout global, outra sessão independente da mesma identidade continuou acessando o recurso protegido. Candidato inferido: o encerramento não alcançou todas as sessões."
                    : "Após resposta de sucesso do logout global, a própria sessão iniciadora continuou acessando o recurso protegido. Candidato inferido: o encerramento não foi aplicado.")
                : $"Logout global sem conclusão: {o.Code}. Exige login JSON, recurso protegido com identidade verificável, duas sessões independentes, contrato de logout global e controle novo; nenhuma aprovação inferida.";
        var evidence = JsonSerializer.Serialize(new
        {
            kind = "session-global-logout-v1",
            observation = o,
            limitation = "Duas sessões Bearer da mesma conta abertas pelo próprio Sentinel; POST sem corpo ou JSON vazio. Não cobre sessões de outros dispositivos/clientes, cookies, refresh tokens, atraso de propagação, troca de senha ou desligamento pelo administrador, nem todos os recursos. Sucesso HTTP do logout não prova a operação pretendida.",
        });
        return Task.FromResult(new PluginExecutionResult(request.ContractVersion,
            passed || failed ? PluginExecutionOutcome.Succeeded : PluginExecutionOutcome.Inconclusive,
            [new("AUTH-SES-03-GLOBAL", state, summary, passed ? "Reproduced" : failed ? "Inferred" : "NotAssessed", failed ? "Medium" : "Info")],
            [new(evidence, evidence)], []));
    }
}
