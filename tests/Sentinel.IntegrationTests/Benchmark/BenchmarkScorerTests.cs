using Sentinel.Core;

namespace Sentinel.IntegrationTests.Benchmark;

public sealed class BenchmarkScorerTests
{
    private static readonly GroundTruth Truth = new("Fixture", "fixture@sha256:0",
        new() { ["vulnerable"] = new([]), ["secure"] = new([]) }, ["SIM-001"],
        [
            new("SQLI", "SQLi", "GET /users/{name}", new() { ["vulnerable"] = true, ["secure"] = false }, ["WEB-INJ-01"], "/users/"),
            new("BOLA", "BOLA", "GET /books/{id}", new() { ["vulnerable"] = true, ["secure"] = false }, ["API-AUTHZ-02"], "/books"),
            new("CORS", "Sem CORS", "*", new() { ["vulnerable"] = false, ["secure"] = false }, ["WEB-CFG-02"]),
            new("REDOS", "ReDoS", "PUT /email", new() { ["vulnerable"] = true, ["secure"] = false }, []),
        ]);

    private static AuditControlResult R(string control, string state, string? location = null) =>
        new(control, state, "resumo", "Reproduced", "Info", "plugin", "1.0.0", location);

    [Fact]
    public void Classifica_deteccao_aprovacao_indevida_falso_positivo_e_lacuna()
    {
        var score = BenchmarkScorer.Score(Truth, "vulnerable",
        [
            R("WEB-INJ-01", "Failed", "GET /users/{name}"),
            R("API-AUTHZ-02", "Passed", "idor:primary-to-secondary:/books/{id}"),
            R("WEB-CFG-02", "Failed"),
            R("SIM-001", "Failed"),
        ]);
        var byId = score.Cases.ToDictionary(c => c.CaseId, c => c.Outcome);
        Assert.Equal("Detected", byId["SQLI"]);
        Assert.Equal("WronglyApproved", byId["BOLA"]);
        Assert.Equal("FalsePositive", byId["CORS"]);
        Assert.Equal("NotCovered", byId["REDOS"]);
        Assert.Equal((2, 1, 1, 1, 1), (score.Present, score.Detected, score.WronglyApproved, score.FalsePositives, score.NotCovered));
        Assert.Empty(score.Unmapped); // SIM-001 não é pontuado
    }

    [Fact]
    public void Local_impede_atribuir_falha_de_outro_caminho_e_sobra_vira_triagem()
    {
        var score = BenchmarkScorer.Score(Truth, "secure",
        [
            R("API-AUTHZ-02", "Failed", "idor:primary-to-secondary:/users/{name}"),
            R("WEB-CFG-02", "Passed"),
            R("WEB-INJ-01", "Inconclusive", "GET /users/{name}"),
        ]);
        var byId = score.Cases.ToDictionary(c => c.CaseId, c => c.Outcome);
        Assert.Equal("NotEvaluated", byId["BOLA"]);
        Assert.Equal("CorrectlyApproved", byId["CORS"]);
        Assert.Equal("NotEvaluated", byId["SQLI"]);
        Assert.Single(score.Unmapped);
        Assert.Contains("/users/{name}", score.Unmapped[0]);
    }

    [Fact]
    public void Gabarito_do_vampi_e_coerente()
    {
        var truth = BenchmarkScorer.Load(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../benchmarks/vampi/ground-truth.json")));
        Assert.Equal(["secure", "vulnerable"], truth.Modes.Keys.Order().ToArray());
        Assert.Equal(truth.Cases.Length, truth.Cases.Select(c => c.Id).Distinct().Count());
        Assert.All(truth.Cases, c => Assert.True(c.Present.ContainsKey("vulnerable") && c.Present.ContainsKey("secure"), c.Id));
        Assert.All(truth.Cases, c => Assert.DoesNotContain(c.Controls, truth.UnscoredControls.Contains));
        Assert.Contains(truth.Cases, c => !c.Present["vulnerable"] && !c.Present["secure"]); // há controles negativos
        Assert.Contains(truth.Cases, c => c.Present["vulnerable"] && !c.Present["secure"]);
    }
}
