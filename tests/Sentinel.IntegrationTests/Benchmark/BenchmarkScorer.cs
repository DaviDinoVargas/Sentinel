using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Sentinel.Core;

namespace Sentinel.IntegrationTests.Benchmark;

// Pontuação do benchmark contra um gabarito com verdade conhecida. Não depende de rede nem do host:
// recebe os resultados de controle das auditorias de um modo e o gabarito, e classifica cada caso.
//   presente + controle mapeado Failed         → Detected
//   presente + só Passed nos controles mapeados → WronglyApproved (o pior erro: aprovou algo vulnerável)
//   presente + nada conclusivo                  → NotEvaluated
//   ausente  + Failed                           → FalsePositive
//   ausente  + Passed                           → CorrectlyApproved
//   ausente  + nada conclusivo                  → NotEvaluated
//   caso sem controle mapeado                   → NotCovered (lacuna de catálogo, não de execução)
// Falhas que não casam com nenhum caso viram "unmapped" para triagem manual (achado extra ou falso positivo).
public sealed record GroundTruth(string Target, string Image, Dictionary<string, GroundTruthMode> Modes, string[] UnscoredControls, GroundTruthCase[] Cases);
public sealed record GroundTruthMode(Dictionary<string, string> Env);
public sealed record GroundTruthCase(string Id, string Title, string Endpoint, Dictionary<string, bool> Present, string[] Controls, string? Location = null, string? Basis = null, bool Incidental = false);

public sealed record CaseOutcome(string CaseId, string Title, bool Present, string Outcome, string[] Evidence);
public sealed record ModeScore(string Mode, CaseOutcome[] Cases, string[] Unmapped, int Present, int Detected, int WronglyApproved,
    int FalsePositives, int Absent, int CorrectlyApproved, int NotEvaluated, int NotCovered)
{
    public double DetectionRate => Present == 0 ? 0 : (double)Detected / Present;
}

public static class BenchmarkScorer
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };

    public static GroundTruth Load(string path) =>
        JsonSerializer.Deserialize<GroundTruth>(File.ReadAllText(path), Json) ?? throw new InvalidDataException("Gabarito vazio.");

    public static ModeScore Score(GroundTruth truth, string mode, IReadOnlyCollection<AuditControlResult> results)
    {
        if (!truth.Modes.ContainsKey(mode)) throw new ArgumentException($"Modo desconhecido no gabarito: {mode}.");
        var scored = results.Where(r => !truth.UnscoredControls.Contains(r.ControlId, StringComparer.Ordinal)).ToArray();
        var outcomes = new List<CaseOutcome>();
        var explained = new HashSet<AuditControlResult>(ReferenceEqualityComparer.Instance);
        foreach (var item in truth.Cases)
        {
            var present = item.Present.TryGetValue(mode, out var flag) ? flag : throw new InvalidDataException($"{item.Id} sem estado para {mode}.");
            if (item.Controls.Length == 0) { outcomes.Add(new(item.Id, item.Title, present, "NotCovered", [])); continue; }
            var matching = scored.Where(r => item.Controls.Contains(r.ControlId, StringComparer.Ordinal) && Matches(item, r)).ToArray();
            var failed = matching.Where(r => r.State == "Failed").ToArray();
            var passed = matching.Where(r => r.State == "Passed").ToArray();
            foreach (var r in failed) explained.Add(r);
            var outcome = (present, failed.Length > 0, passed.Length > 0) switch
            {
                (true, true, _) => "Detected",
                (true, false, true) => "WronglyApproved",
                (false, true, _) => "FalsePositive",
                (false, false, true) => "CorrectlyApproved",
                _ => "NotEvaluated",
            };
            var evidence = (failed.Length > 0 ? failed : passed.Length > 0 ? passed : matching)
                .Select(r => $"{r.ControlId} {r.State} [{r.PluginId}] {Shorten(r.Location ?? r.SourceRuleId)}: {Shorten(r.Summary, 220)}")
                .Distinct().Take(6).ToArray();
            outcomes.Add(new(item.Id, item.Title, present, outcome, evidence));
        }
        var unmapped = scored.Where(r => r.State == "Failed" && !explained.Contains(r))
            .Select(r => $"{r.ControlId} {r.Severity} [{r.PluginId}] {Shorten(r.Location ?? r.SourceRuleId)}: {Shorten(r.Summary, 220)}")
            .Distinct().ToArray();
        int Count(string outcome) => outcomes.Count(o => o.Outcome == outcome);
        var covered = outcomes.Where(o => o.Outcome != "NotCovered").ToArray();
        return new(mode, outcomes.ToArray(), unmapped,
            covered.Count(o => o.Present), Count("Detected"), Count("WronglyApproved"), Count("FalsePositive"),
            covered.Count(o => !o.Present), Count("CorrectlyApproved"), Count("NotEvaluated"), Count("NotCovered"));
    }

    // Um caso com "location" só casa com resultados cujo local ou regra citam aquele trecho; resultados sem
    // local (controles de resposta inteira) casam sempre. Evita atribuir uma falha de /users a /books.
    // "location" aceita alternativas separadas por '|' (ex.: "/console|/users/v1/").
    private static bool Matches(GroundTruthCase item, AuditControlResult result) =>
        item.Location is null ||
        (result.Location is null && result.SourceRuleId is null) ||
        item.Location.Split('|', StringSplitOptions.RemoveEmptyEntries).Any(part =>
            (result.Location?.Contains(part, StringComparison.OrdinalIgnoreCase) ?? false) ||
            (result.SourceRuleId?.Contains(part, StringComparison.OrdinalIgnoreCase) ?? false));

    private static string Shorten(string? value, int max = 80) =>
        value is null ? "-" : value.Length <= max ? value : value[..max] + "...";

    public static string Markdown(GroundTruth truth, IReadOnlyList<ModeScore> scores, DateTimeOffset when, string variant = "como está")
    {
        var text = new StringBuilder();
        text.AppendLine($"# Benchmark {truth.Target} — {when:yyyy-MM-dd HH:mm} UTC");
        text.AppendLine();
        text.AppendLine($"Imagem: `{truth.Image}` — variante: {variant}");
        text.AppendLine();
        text.AppendLine("| Modo | Presentes | Detectadas | Aprovadas indevidamente | Falsos positivos | Ausentes aprovadas | Não avaliadas | Sem controle |");
        text.AppendLine("|---|---|---|---|---|---|---|---|");
        foreach (var s in scores)
            text.AppendLine($"| {s.Mode} | {s.Present} | {s.Detected} ({s.DetectionRate:P0}) | {s.WronglyApproved} | {s.FalsePositives} | {s.CorrectlyApproved}/{s.Absent} | {s.NotEvaluated} | {s.NotCovered} |");
        foreach (var s in scores)
        {
            text.AppendLine();
            text.AppendLine($"## Modo {s.Mode}");
            text.AppendLine();
            text.AppendLine("| Caso | Presente | Resultado | Evidência |");
            text.AppendLine("|---|---|---|---|");
            foreach (var c in s.Cases)
                text.AppendLine($"| {c.CaseId} | {(c.Present ? "sim" : "não")} | {c.Outcome} | {string.Join("<br>", c.Evidence).Replace("|", "\\|")} |");
            text.AppendLine();
            text.AppendLine($"Falhas sem caso no gabarito (triagem manual): {s.Unmapped.Length}");
            foreach (var u in s.Unmapped) text.AppendLine($"- {u}");
        }
        return text.ToString();
    }
}
