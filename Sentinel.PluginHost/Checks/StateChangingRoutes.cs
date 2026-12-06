using System.Text.RegularExpressions;

namespace Sentinel.PluginHost.Checks;

// Rotas cujo NOME indica uma ação que muda estado (recriar banco, reset, seed, purge, delete, logout...).
// Serve a dois propósitos:
// - leitura de confirmação dos plugins ativos: um GET com nome de ação NUNCA é usado como "leitura segura"
//   (no VAmPI, GET /createdb recria o banco inteiro);
// - SRC-API-01: GET com nome de ação e sem segurança declarada no contrato é achado estático (ação
//   destrutiva exposta por um método que caches, prefetch, crawlers e links disparam sem intenção).
// A decisão olha só segmentos literais (não templates) e quebra cada segmento em palavras (kebab, snake e
// camelCase), comparando palavra a palavra: "createdb", "reset-password", "purgeCache" e "db_seed" casam;
// "datasets", "resetting-guide" (palavra composta diferente) e "{deleteId}" não.
public static partial class StateChangingRoutes
{
    private static readonly HashSet<string> Words = new(StringComparer.Ordinal)
    {
        "createdb", "initdb", "dropdb", "resetdb", "seeddb", "migratedb", "cleardb", "wipedb",
        "reset", "purge", "drop", "truncate", "wipe", "delete", "remove", "destroy", "erase", "clear", "flush",
        "seed", "init", "initialize", "install", "setup", "bootstrap", "provision", "migrate", "rebuild", "reindex", "restore",
        "shutdown", "restart", "reboot", "kill", "logout", "signout", "revoke", "unsubscribe", "cancel", "approve", "reject",
        "execute", "exec", "run", "trigger", "enable", "disable", "activate", "deactivate", "suspend", "ban", "unban", "promote", "demote",
    };

    // Palavras de um segmento literal: "purgeCache" → [purge, cache]; "db_seed" → [db, seed]; "createdb" → [createdb].
    internal static IEnumerable<string> SegmentWords(string segment)
        => WordSplit().Split(segment).Where(word => word.Length > 0).Select(word => word.ToLowerInvariant());

    public static bool IsStateChanging(string path)
        => path.Split('/', StringSplitOptions.RemoveEmptyEntries).Where(segment => !segment.StartsWith('{'))
            .Any(segment => Words.Contains(new string(segment.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant()) || SegmentWords(segment).Any(Words.Contains));

    // Palavra que motivou a classificação (para evidência), ou null.
    public static string? ActionWord(string path)
        => path.Split('/', StringSplitOptions.RemoveEmptyEntries).Where(segment => !segment.StartsWith('{'))
            .SelectMany(segment => SegmentWords(segment).Prepend(new string(segment.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant()))
            .FirstOrDefault(Words.Contains);

    // Fronteiras: qualquer caractere não alfanumérico, e a transição minúscula/dígito → maiúscula (camelCase).
    [GeneratedRegex(@"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])", RegexOptions.CultureInvariant)]
    private static partial Regex WordSplit();
}
