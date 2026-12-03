namespace Sentinel.Core;

public sealed record ScopeRules(DateTimeOffset? StartsAtUtc, IReadOnlyList<string> Methods, IReadOnlyList<string> Actions, IReadOnlyList<string> Exclusions)
{
    public static ScopeRules LegacyHttp => new(null, ["GET"], ["simulated", "lab-active", "authenticated-lab"], []);
    public static bool SafePath(string path) => path.StartsWith('/') && !path.Contains('%') && !path.Contains('\\') &&
        !path.Contains('?') && !path.Contains('#') && !path.Any(char.IsControl) && !path.Split('/').Any(p => p is "." or "..");
    // V59: caminho de REQUISIÇÃO com percent-encoding (sondas de rota mandam aspa, espaço, < > como %27, %20...).
    // Aceito só quando nenhum byte codificado muda a estrutura do caminho ('/', '\', '.', '%', '?', '#', controle)
    // e o caminho decodificado continua seguro. Devolve o caminho DECODIFICADO, que é o usado para prefixo de
    // escopo e exclusões — senão /created%62 escaparia da exclusão /createdb. Definições de escopo e exclusões
    // continuam exigindo SafePath (sem %). Null = recusar.
    public static string? DecodedRequestPath(string path)
    {
        if (!path.StartsWith('/') || path.Contains('\\') || path.Contains('?') || path.Contains('#') || path.Any(char.IsControl)) return null;
        if (!path.Contains('%')) return SafePath(path) ? path : null;
        for (var index = 0; index < path.Length; index++)
        {
            if (path[index] != '%') continue;
            if (index + 2 >= path.Length || !Uri.IsHexDigit(path[index + 1]) || !Uri.IsHexDigit(path[index + 2])) return null;
            var value = Convert.ToByte(path.Substring(index + 1, 2), 16);
            if (value is < 0x20 or 0x7F or (byte)'/' or (byte)'\\' or (byte)'.' or (byte)'%' or (byte)'?' or (byte)'#') return null;
            index += 2;
        }
        string decoded;
        try { decoded = Uri.UnescapeDataString(path); } catch (UriFormatException) { return null; }
        return decoded.Contains('�') || decoded.Contains('%') || decoded.Any(char.IsControl) || decoded.Split('/').Any(p => p is "." or "..") ? null : decoded;
    }
    public static bool Within(string path, string prefix) => path == prefix.TrimEnd('/') || path.StartsWith(prefix.TrimEnd('/') + "/", StringComparison.Ordinal);
    public void Validate(Uri baseUri, DateTimeOffset expiry)
    {
        if (StartsAtUtc >= expiry || Methods is null || Actions is null || Exclusions is null ||
            Methods.Count is < 1 or > 7 || Actions.Count is < 1 or > 3 || Exclusions.Count > 50 ||
            Methods.Any(m => m is not ("GET" or "HEAD" or "OPTIONS" or "POST" or "PUT" or "PATCH" or "DELETE")) ||
            Actions.Any(a => a is not ("simulated" or "lab-active" or "authenticated-lab")) ||
            Exclusions.Any(p => p is null || p.Length > 512 || !SafePath(p) || !Within(p, baseUri.AbsolutePath)) ||
            Methods.Distinct().Count() != Methods.Count || Actions.Distinct().Count() != Actions.Count)
            throw new ArgumentException("Informe janela válida, métodos HTTP e perfis conhecidos; até 50 exclusões de caminho dentro da URL base, sem percent-encoding ou query.");
    }
}
