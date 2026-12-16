using System.Text.Json;
using System.Text.RegularExpressions;

namespace Sentinel.PluginHost.Checks;

// composer.json (Packagist): require e require-dev. Requisitos de plataforma (php, hhvm, ext-*, lib-*,
// composer, composer-plugin-api, composer-runtime-api) não são pacotes e ficam de fora sem contar como problema.
public static partial class ManifestParsers
{
    private static Result Composer(string content)
    {
        var found = new List<Declared>(); var issues = new List<string>();
        using var json = JsonDocument.Parse(content, new JsonDocumentOptions { MaxDepth = 32 });
        if (json.RootElement.ValueKind != JsonValueKind.Object || json.RootElement.EnumerateObject().GroupBy(property => property.Name).Any(group => group.Count() != 1))
            throw new JsonException("Manifesto ambíguo ou inválido.");
        foreach (var kind in new[] { "require", "require-dev" })
        {
            if (!json.RootElement.TryGetProperty(kind, out var packages)) continue;
            if (packages.ValueKind != JsonValueKind.Object) { issues.Add($"{kind} não é objeto"); continue; }
            if (packages.EnumerateObject().GroupBy(property => property.Name.ToLowerInvariant()).Any(group => group.Count() != 1)) issues.Add($"{kind} com pacote repetido");
            foreach (var package in packages.EnumerateObject())
            {
                if (ComposerPlatform().IsMatch(package.Name)) continue;
                if (!ValidName("Packagist", package.Name.ToLowerInvariant()) || package.Value.ValueKind != JsonValueKind.String) { issues.Add($"{kind}: entrada inválida"); continue; }
                found.Add(new("Packagist", package.Name.ToLowerInvariant(), SafeVersion(package.Value.GetString()!), kind));
            }
        }
        return new(found, issues);
    }

    [GeneratedRegex(@"\A(?:php(?:-64bit|-ipv6|-zts|-debug)?|hhvm|composer(?:-plugin-api|-runtime-api)?|ext-[A-Za-z0-9_.-]+|lib-[A-Za-z0-9_.-]+)\z", RegexOptions.IgnoreCase)] private static partial Regex ComposerPlatform();
    [GeneratedRegex(@"\A[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:(?:[_.]|-{1,2})?[a-z0-9]+)*\z")] private static partial Regex PackagistName();
}
