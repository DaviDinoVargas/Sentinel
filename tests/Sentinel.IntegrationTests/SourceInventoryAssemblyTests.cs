using System.Text.Json;
using System.Text.Json.Nodes;
using Sentinel.Contracts;
using Sentinel.Execution;
using Sentinel.PluginHost.Checks;

namespace Sentinel.IntegrationTests;

// V61: inventário de dependências sem teto de 100 declarações. O produtor publica relatório + partes; o host
// remonta e recusa qualquer combinação incompleta; o SUP-06 só compara inventários do mesmo conjunto de adaptadores.
public sealed class SourceInventoryAssemblyTests
{
    private static readonly string Hash = new('a', 64);

    private static JsonObject Dependency(int index) => new()
    {
        ["ecosystem"] = "npm", ["name"] = "pkg-" + index, ["declaredVersion"] = "1.0." + index, ["kind"] = "dependencies", ["file"] = "package.json",
    };

    private static string Report(int count, int parts, int preview = 2, string? adapterSet = ManifestParsers.AdapterSet) => new JsonObject
    {
        ["kind"] = "source-inventory-v1", ["sourceSha256"] = Hash, ["adapterSet"] = adapterSet, ["dependencyParts"] = parts,
        ["parsedManifests"] = 1, ["unparsedCount"] = 0, ["dependencyCount"] = count, ["exportedDependencies"] = Math.Min(preview, count),
        ["truncated"] = preview < count, ["dependencies"] = new JsonArray(Enumerable.Range(0, Math.Min(preview, count)).Select(i => (JsonNode)Dependency(i)).ToArray()),
    }.ToJsonString();

    private static string Part(int chunk, int chunks, IEnumerable<int> items, string? hash = null, string kind = "source-inventory-dependencies-v2") => new JsonObject
    {
        ["kind"] = kind, ["chunk"] = chunk, ["chunks"] = chunks, ["sourceSha256"] = hash ?? Hash,
        ["dependencies"] = new JsonArray(items.Select(i => (JsonNode)Dependency(i)).ToArray()),
    }.ToJsonString();

    [Fact]
    public void Partes_fora_de_ordem_viram_inventario_completo_aceito_pelo_diff()
    {
        var result = SourceInventoryAssembler.Assemble(Report(5, 2), [Part(2, 2, [3, 4]), Part(1, 2, [0, 1, 2])], Hash, 10, 100);
        Assert.Empty(result.Issues);
        using var json = JsonDocument.Parse(result.Json!);
        Assert.Equal(5, json.RootElement.GetProperty("dependencies").GetArrayLength());
        Assert.Equal(5, json.RootElement.GetProperty("exportedDependencies").GetInt32());
        Assert.False(json.RootElement.GetProperty("truncated").GetBoolean());
        Assert.Equal("pkg-0", json.RootElement.GetProperty("dependencies")[0].GetProperty("name").GetString());
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("duplicate")]
    [InlineData("other-source")]
    [InlineData("wrong-total")]
    [InlineData("count-mismatch")]
    [InlineData("wrong-kind")]
    [InlineData("parts-without-declaration")]
    [InlineData("report-other-source")]
    public void Parte_ausente_repetida_ou_de_outra_fonte_nao_monta_inventario(string variant)
    {
        var report = Report(5, 2);
        string[] parts = [Part(1, 2, [0, 1, 2]), Part(2, 2, [3, 4])];
        switch (variant)
        {
            case "missing": parts = [parts[0]]; break;
            case "duplicate": parts = [parts[0], parts[0]]; break;
            case "other-source": parts = [parts[0], Part(2, 2, [3, 4], hash: new string('b', 64))]; break;
            case "wrong-total": parts = [parts[0], Part(2, 3, [3, 4])]; break;
            case "count-mismatch": parts = [parts[0], Part(2, 2, [3])]; break;
            case "wrong-kind": parts = [parts[0], Part(2, 2, [3, 4], kind: "sentinel-openapi-inventory-v2")]; break;
            case "parts-without-declaration": report = JsonNode.Parse(report)!.AsObject().Also(node => node.Remove("dependencyParts")).ToJsonString(); break;
            case "report-other-source": report = report.Replace(Hash, new string('c', 64), StringComparison.Ordinal); break;
        }
        var result = SourceInventoryAssembler.Assemble(report, parts, Hash, 10, 100);
        Assert.Null(result.Json);
        Assert.NotEmpty(result.Issues);
    }

    [Fact]
    public void Relatorio_sem_partes_passa_inalterado_e_orcamento_e_respeitado()
    {
        var small = Report(2, 0);
        Assert.Equal(small, SourceInventoryAssembler.Assemble(small, [], Hash, 10, 100).Json);
        var legacy = JsonNode.Parse(Report(2, 0))!.AsObject().Also(node => node.Remove("dependencyParts")).ToJsonString();
        Assert.Equal(legacy, SourceInventoryAssembler.Assemble(legacy, [], Hash, 10, 100).Json);
        Assert.Null(SourceInventoryAssembler.Assemble(Report(5, 2), [Part(1, 2, [0, 1, 2]), Part(2, 2, [3, 4])], Hash, 1, 100).Json);
        Assert.Null(SourceInventoryAssembler.Assemble(Report(5, 2), [Part(1, 2, [0, 1, 2]), Part(2, 2, [3, 4])], Hash, 10, 4).Json);
    }

    private static Task<PluginExecutionResult> Diff(string current, string prior) => new SbomDiffCheck().RunAsync(
        new PluginExecutionRequest("1.0", Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "sbom-assembly-fixture",
            "source://fixture/project", "source-analysis", DateTimeOffset.UtcNow.AddMinutes(1), DateTimeOffset.UtcNow,
            CurrentSourceInventoryJson: current, PriorSourceInventoryJson: prior), CancellationToken.None);

    private static string Full(int count, string? adapterSet = ManifestParsers.AdapterSet, int versionOffset = 0) => new JsonObject
    {
        ["kind"] = "source-inventory-v1", ["sourceSha256"] = Hash, ["adapterSet"] = adapterSet, ["parsedManifests"] = 1, ["unparsedCount"] = 0,
        ["dependencyCount"] = count, ["exportedDependencies"] = count, ["truncated"] = false,
        ["dependencies"] = new JsonArray(Enumerable.Range(0, count).Select(i => (JsonNode)Dependency(i).Also(d => d["declaredVersion"] = "1.0." + (i + versionOffset))).ToArray()),
    }.ToJsonString();

    [Fact]
    public async Task Conjuntos_de_adaptadores_diferentes_nao_sao_comparados()
    {
        var legacy = JsonNode.Parse(Full(3))!.AsObject().Also(node => node.Remove("adapterSet")).ToJsonString();
        var result = await Diff(Full(3), legacy);
        Assert.Equal("Inconclusive", Assert.Single(result.Checks).State);
        Assert.Contains("conjuntos de adaptadores", Assert.Single(result.Checks).Summary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Diferenca_grande_segue_em_partes_alem_do_resumo()
    {
        var result = await Diff(Full(400, versionOffset: 1), Full(400));
        Assert.Equal("Informational", Assert.Single(result.Checks).State);
        using var summary = JsonDocument.Parse(result.Evidence[0].EvidenceSummary);
        Assert.Equal(400, summary.RootElement.GetProperty("changedCount").GetInt32());
        Assert.False(summary.RootElement.GetProperty("listsComplete").GetBoolean());
        var parts = result.Evidence.Skip(1).Select(item => JsonDocument.Parse(item.EvidenceSummary)).ToArray();
        Assert.Equal(summary.RootElement.GetProperty("changeParts").GetInt32(), parts.Length);
        Assert.Equal(400, parts.Sum(part => part.RootElement.GetProperty("entries").GetArrayLength()));
        Assert.All(result.Evidence, item => Assert.True(item.EvidenceSummary.Length < 16_000));
        foreach (var part in parts) part.Dispose();
    }
}

internal static class JsonNodeTestExtensions
{
    internal static T Also<T>(this T value, Action<T> change) { change(value); return value; }
}
