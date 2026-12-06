using System.Text.Json.Nodes;
using Sentinel.PluginHost.Checks;

namespace Sentinel.IntegrationTests;

// V60: lacunas restantes do benchmark VAmPI. Testes de unidade das decisões que não dependem de alvo
// (rota com nome de ação, localização de registro por marcador em listagem inteira ou truncada).
public sealed class BenchmarkGapTests
{
    [Theory]
    [InlineData("/createdb", true)]
    [InlineData("/api/v1/db_seed", true)]
    [InlineData("/admin/purgeCache", true)]
    [InlineData("/jobs/{id}/run", true)]
    [InlineData("/users/v1/_debug", false)]
    [InlineData("/datasets/{deleteId}", false)]
    [InlineData("/docs/resetting-guide", false)]
    [InlineData("/users/v1", false)]
    [InlineData("/books/v1/{book_title}", false)]
    public void Rota_com_nome_de_acao_e_reconhecida_por_palavra(string path, bool expected)
        => Assert.Equal(expected, StateChangingRoutes.IsStateChanging(path));

    [Fact]
    public void Registro_e_localizado_pelo_marcador_em_listagem_completa_e_truncada()
    {
        const string marker = "snt0123456789ab";
        var full = "{\"users\":[{\"username\":\"name1\",\"admin\":false},{\"username\":\"" + marker + "\",\"email\":\"x@example.com\",\"admin\":true}]}";
        var leaves = MassAssignmentCheck.Record(full, marker);
        Assert.Contains(leaves, leaf => leaf.Name == "admin" && leaf.Value is JsonValue v && v.GetValue<bool>());
        Assert.DoesNotContain(leaves, leaf => leaf.Name == "username" && leaf.Value!.GetValue<string>() == "name1");

        var truncated = full[..(full.IndexOf("true", StringComparison.Ordinal) + 5)] + ",{\"username\":\"cut";
        var lenient = MassAssignmentCheck.Record(truncated, marker);
        Assert.Contains(lenient, leaf => leaf.Name == "admin" && leaf.Value is JsonValue v && v.GetValue<bool>());

        Assert.Empty(MassAssignmentCheck.Record(full, "snt-not-there"));
    }
}
