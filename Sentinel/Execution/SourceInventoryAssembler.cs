// The caller must verify artifact integrity, project, audit binding and producer provenance first.
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sentinel.Execution;

internal sealed record SourceInventoryAssembly(string? Json, IReadOnlyList<string> Issues);

// SRC-INV-01 publica um relatório "source-inventory-v1" (contagens e prévia de até 100 declarações) e, desde a
// V61, a lista COMPLETA em partes "source-inventory-dependencies-v2" (cada evidência fica abaixo do limite de 16 mil
// caracteres do repositório de artefatos). Esta etapa junta as partes e devolve um único inventário no formato do
// relatório, com todas as declarações; qualquer parte ausente, repetida, de outra fonte ou com contagem divergente
// devolve null (o SUP-06 trata como inventário indisponível, nunca como "sem mudanças").
// Relatórios antigos (sem partes) passam inalterados: a completude continua sendo julgada pelo consumidor.
internal static class SourceInventoryAssembler
{
    internal const string ReportKind = "source-inventory-v1";
    internal const string PartKind = "source-inventory-dependencies-v2";

    internal static SourceInventoryAssembly Assemble(string report, IReadOnlyList<string> parts, string expectedSourceHash, int maximumParts, int maximumDependencies)
    {
        if (maximumParts < 1 || maximumDependencies < 1) throw new ArgumentException("Invalid inventory assembly policy.");
        JsonObject root;
        try
        {
            root = JsonNode.Parse(report, documentOptions: new JsonDocumentOptions { MaxDepth = 16 }) as JsonObject ?? throw new JsonException();
        }
        catch (Exception error) when (error is JsonException or ArgumentException or InvalidOperationException) { return new(null, ["report-malformed"]); }
        if (Text(root, "kind") != ReportKind) return new(null, ["report-kind"]);
        if (!string.Equals(Text(root, "sourceSha256"), expectedSourceHash, StringComparison.OrdinalIgnoreCase)) return new(null, ["report-source-hash-mismatch"]);
        var declaredParts = Int(root, "dependencyParts");
        if (declaredParts is null)
            return parts.Count == 0 ? new(report, []) : new(null, ["parts-without-declaration"]);
        if (!root.TryGetPropertyValue("dependencyCount", out var countNode) || countNode is not JsonValue countValue || !countValue.TryGetValue<int>(out var declaredCount) || declaredCount < 0)
            return new(null, ["report-count"]);
        // Sem partes: a prévia já é a lista inteira (ou o consumidor recusa pela contagem/truncamento).
        if (declaredParts.Value == 0)
            return parts.Count == 0 ? new(report, []) : new(null, ["part-count-mismatch"]);
        if (declaredParts.Value > maximumParts || parts.Count > maximumParts) return new(null, ["part-budget-exceeded"]);
        if (declaredCount > maximumDependencies) return new(null, ["dependency-budget-exceeded"]);

        var ordered = new SortedDictionary<int, JsonArray>();
        foreach (var text in parts)
        {
            JsonObject part;
            try { part = JsonNode.Parse(text, documentOptions: new JsonDocumentOptions { MaxDepth = 16 }) as JsonObject ?? throw new JsonException(); }
            catch (Exception error) when (error is JsonException or ArgumentException or InvalidOperationException) { return new(null, ["part-malformed"]); }
            if (Text(part, "kind") != PartKind || !string.Equals(Text(part, "sourceSha256"), expectedSourceHash, StringComparison.OrdinalIgnoreCase))
                return new(null, ["part-provenance"]);
            if (Int(part, "chunk") is not { } number || Int(part, "chunks") is not { } total || total != declaredParts.Value || number < 1 || number > total)
                return new(null, ["part-numbering"]);
            if (part["dependencies"] is not JsonArray dependencies || dependencies.Any(item => item is not JsonObject)) return new(null, ["part-shape"]);
            if (!ordered.TryAdd(number, dependencies)) return new(null, ["duplicate-part"]);
        }
        if (ordered.Count != declaredParts.Value) return new(null, ["missing-parts"]);
        var all = new List<JsonNode>();
        foreach (var dependencies in ordered.Values)
            foreach (var item in dependencies) all.Add(item!.DeepClone());
        if (all.Count != declaredCount) return new(null, ["dependency-count-mismatch"]);
        return new(Complete(root, all), []);
    }

    // Mesmo relatório, com a lista inteira no lugar da prévia. "truncated" passa a refletir só a lista de
    // declarações (a prévia de extensões e de manifestos não lidos não limita a comparação; unparsedCount continua lá).
    private static string Complete(JsonObject report, List<JsonNode> dependencies)
    {
        var copy = (JsonObject)report.DeepClone();
        copy["dependencies"] = new JsonArray(dependencies.ToArray());
        copy["exportedDependencies"] = dependencies.Count;
        copy["dependencyLimit"] = dependencies.Count;
        copy["truncated"] = false;
        copy["assembledFromParts"] = true;
        return copy.ToJsonString();
    }

    private static string? Text(JsonObject node, string name) =>
        node.TryGetPropertyValue(name, out var value) && value is JsonValue text && text.TryGetValue<string>(out var result) ? result : null;

    private static int? Int(JsonObject node, string name) =>
        node.TryGetPropertyValue(name, out var value) && value is JsonValue number && number.TryGetValue<int>(out var result) ? result : null;
}
