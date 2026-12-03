using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace Sentinel.Execution;

// V59 (AUTH-JWT-01, chave fraca): o host tenta reproduzir OFFLINE a assinatura HMAC (HS256/384/512) do token
// que o próprio gateway já usou nesta auditoria, contra candidatos de chave previsíveis. Nenhuma requisição
// ao alvo: se uma chave candidata reproduz a assinatura, ela é a chave de assinatura (prova criptográfica,
// não inferência) e qualquer pessoa com a mesma lista forja tokens válidos. Só o veredito sai daqui
// (weakKey true/false/null, candidatos testados, se a busca foi completa); a chave e o token nunca saem.
//
// Candidatos: lista embutida de palavras comuns de exemplo/tutorial/padrão de framework com mutações
// (caixa, prefixos e sufixos usuais) + todos os números de 1 a 6 dígitos + uma lista do operador
// (JwtWeakKeys:WordlistPath, uma chave por linha, lida em fluxo) para quem tem wordlists maiores offline.
// Orçamento por token: JwtWeakKeys:MaxCandidates (padrão 5 milhões) e 4 s de CPU; esgotado → weakKey null
// e complete=false, nunca "forte". Resultado em cache por impressão digital do token (só nesta instância).
public static class JwtWeakKey
{
    public sealed record Verdict(bool? WeakKey, int Candidates, bool Complete);

    private static readonly string[] Words =
    [
        "secret", "key", "random", "password", "pass", "passwd", "changeme", "change_me", "change-me", "changeit", "default",
        "test", "testing", "tester", "dev", "development", "local", "localhost", "stage", "staging", "prod", "production",
        "admin", "administrator", "root", "token", "jwt", "jwtsecret", "jwt_secret", "jwt-secret", "jwtkey", "jwt_key", "jwt-key",
        "secretkey", "secret_key", "secret-key", "secrettoken", "tokensecret", "token_secret", "signing", "signingkey", "signing_key",
        "signing-key", "private", "privatekey", "private_key", "apikey", "api_key", "api-key", "apisecret", "api_secret", "auth",
        "authsecret", "auth_secret", "authkey", "auth_key", "hmac", "hmacsecret", "hmac_secret", "hs256", "hs512", "sha256",
        "qwerty", "letmein", "welcome", "abc123", "sentinel", "example", "sample", "demo", "hello", "helloworld", "hello_world",
        "foobar", "foo", "bar", "baz", "guest", "user", "login", "session", "sessionsecret", "session_secret", "cookie",
        "cookiesecret", "cookie_secret", "app", "appsecret", "app_secret", "application", "server", "backend", "api", "service",
        "mysecret", "my_secret", "my-secret", "mysecretkey", "my_secret_key", "supersecret", "super_secret", "super-secret",
        "topsecret", "top_secret", "verysecret", "s3cr3t", "s3cret", "secr3t", "p@ssw0rd", "passw0rd", "password1", "shhhhh",
        "your-256-bit-secret", "your-384-bit-secret", "your-512-bit-secret", "your_jwt_secret", "your-jwt-secret", "yoursecret",
        "your-secret-key", "your_secret_key", "your-secret", "your_secret", "replace-me", "replace_me", "replaceme", "todo",
        "keyboard cat", "keyboardcat", "shhhhhhared-secret", "this is a secret", "thisisasecret", "this-is-a-secret", "mykey",
        "my_key", "notsecret", "not-a-secret", "insecure", "unsafe", "dummy", "placeholder", "null", "none", "undefined", "empty",
        "flask", "django", "express", "rails", "laravel", "spring", "node", "nodejs", "python", "java", "dotnet", "aspnet",
        "golang", "rust", "php", "ruby", "react", "angular", "vue", "nest", "nestjs", "fastapi", "gin", "symfony", "ktor",
    ];
    private static readonly string[] Prefixes = ["", "my", "my_", "my-", "super", "jwt_", "jwt-", "app_", "app-"];
    private static readonly string[] Suffixes = ["", "1", "12", "123", "1234", "12345", "!", "@123", "_key", "-key", "key", "_secret",
        "-secret", "secret", "2020", "2021", "2022", "2023", "2024", "2025", "2026", "2027"];

    private static string? _wordlistPath;
    private static int _maxCandidates = 5_000_000;
    private static readonly TimeSpan TimeBudget = TimeSpan.FromSeconds(4);
    private static readonly ConcurrentDictionary<string, Verdict> Cache = new(StringComparer.Ordinal);

    public static void Configure(string? wordlistPath, int maxCandidates)
    {
        _wordlistPath = string.IsNullOrWhiteSpace(wordlistPath) ? null : wordlistPath;
        _maxCandidates = Math.Clamp(maxCandidates, 10_000, 200_000_000);
    }

    // null quando não se aplica (não é HMAC ou não tem assinatura): o chamador não emite veredito.
    public static Verdict? Evaluate(string token, string? alg)
    {
        if (alg is not ("HS256" or "HS384" or "HS512")) return null;
        var parts = token.Split('.');
        if (parts.Length != 3 || parts[2].Length == 0) return null;
        byte[] signature;
        try { signature = FromBase64Url(parts[2]); } catch (FormatException) { return null; }
        var print = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(token)));
        if (Cache.TryGetValue(print, out var cached)) return cached;

        var input = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        var verdict = Search(input, signature, alg);
        if (Cache.Count > 256) Cache.Clear();
        Cache[print] = verdict;
        return verdict;
    }

    public static Verdict Search(byte[] signingInput, byte[] signature, string alg)
    {
        var size = alg == "HS256" ? 32 : alg == "HS384" ? 48 : 64;
        if (signature.Length != size) return new(null, 0, false);
        // Sem alocação por candidato: chave codificada num buffer reutilizado e MAC numa área da pilha.
        Span<byte> mac = stackalloc byte[64];
        var key = new byte[1024];
        var clock = Stopwatch.StartNew();
        var tried = 0;
        try
        {
            foreach (var candidate in Candidates())
            {
                if (tried >= _maxCandidates || (tried & 0x3FF) == 0 && clock.Elapsed > TimeBudget) return new(null, tried, false);
                tried++;
                var length = Encoding.UTF8.GetBytes(candidate, key);
                var ok = alg switch
                {
                    "HS256" => HMACSHA256.TryHashData(key.AsSpan(0, length), signingInput, mac, out _),
                    "HS384" => HMACSHA384.TryHashData(key.AsSpan(0, length), signingInput, mac, out _),
                    _ => HMACSHA512.TryHashData(key.AsSpan(0, length), signingInput, mac, out _),
                };
                if (ok && CryptographicOperations.FixedTimeEquals(mac[..size], signature)) return new(true, tried, true);
            }
            return new(false, tried, true);
        }
        finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(mac); }
    }

    internal static IEnumerable<string> Candidates()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var word in Words)
        foreach (var variant in new[] { word, Capitalize(word), word.ToUpperInvariant() })
        foreach (var prefix in Prefixes)
        foreach (var suffix in Suffixes)
        {
            var candidate = prefix + variant + suffix;
            if (seen.Add(candidate)) yield return candidate;
        }
        seen.Clear();
        foreach (var line in OperatorLines()) yield return line;
        for (var digits = 1; digits <= 6; digits++)
        {
            var limit = (int)Math.Pow(10, digits);
            for (var value = 0; value < limit; value++) yield return value.ToString("D" + digits, System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    private static string Capitalize(string word) => word.Length == 0 ? word : char.ToUpperInvariant(word[0]) + word[1..];

    // Lida em fluxo (wordlists de gigabytes não vão para a memória); o orçamento corta a leitura.
    private static IEnumerable<string> OperatorLines()
    {
        if (_wordlistPath is null || !File.Exists(_wordlistPath)) yield break;
        IEnumerator<string> lines;
        try { lines = File.ReadLines(_wordlistPath).GetEnumerator(); }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) { yield break; }
        using (lines)
            while (true)
            {
                try { if (!lines.MoveNext()) yield break; }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) { yield break; }
                if (lines.Current.Length is > 0 and <= 256) yield return lines.Current;
            }
    }

    private static byte[] FromBase64Url(string segment)
    {
        var padded = segment.Replace('-', '+').Replace('_', '/');
        padded += new string('=', (4 - padded.Length % 4) % 4);
        return Convert.FromBase64String(padded);
    }
}
