using System.Text.RegularExpressions;

namespace Sentinel.PluginHost.Checks;

// Classificação de NOMES (identificadores de código, campos e parâmetros de contrato) em categorias de dado pessoal ou
// segredo. Nunca olha valores. É heurística por nome: um campo "email" pode não conter e-mail de pessoa, e um dado
// pessoal pode ter nome neutro — por isso quem usa a classificação reporta confiança inferida, nunca conformidade legal.
//
// O nome é quebrado em palavras (camelCase, snake_case, kebab, pontos). Uma palavra ou par sensível só conta quando é
// o VALOR: seguido de qualificador de metadado (passwordLength, emailVerified, tokenExpiry, healthCheck) ou precedido de
// verbo/predicado (isEmailValid, hasPassword, validateCpf, maskEmail) não é dado pessoal.
public static partial class PersonalDataNames
{
    public sealed record Classification(string Category, bool Special);

    // Categorias especiais (LGPD art. 11 / GDPR art. 9) e segredos recebem severidade maior nos consumidores.
    private static readonly (string Category, bool Special, string[][] Patterns)[] Rules =
    [
        ("credential", true, [["password"], ["passwd"], ["pwd"], ["senha"], ["passphrase"], ["secret"], ["token"], ["api", "key"], ["apikey"], ["private", "key"],
            ["access", "key"], ["client", "secret"], ["otp"], ["totp"], ["pin"], ["cvv"], ["cvc"], ["mfa", "code"], ["recovery", "code"], ["session", "id"], ["cookie"]]),
        ("national-id", true, [["cpf"], ["ssn"], ["passport"], ["national", "id"], ["tax", "id"], ["taxpayer", "id"], ["nif"], ["dni"], ["nin"], ["aadhaar"], ["curp"],
            ["rg"], ["social", "security"], ["driver", "license"], ["drivers", "license"], ["cnh"], ["pis"], ["nis"]]),
        ("financial", true, [["credit", "card"], ["card", "number"], ["cardnumber"], ["iban"], ["account", "number"], ["routing", "number"], ["bank", "account"], ["pan", "number"]]),
        ("health", true, [["diagnosis"], ["medical"], ["prescription"], ["allergy"], ["allergies"], ["health", "record"], ["health", "condition"], ["health", "data"], ["disease"], ["blood", "type"]]),
        ("biometric", true, [["biometric", "template"], ["biometric", "data"], ["biometric"], ["biometrics"], ["biometria"], ["face", "template"], ["faceprint"], ["fingerprint", "template"], ["voiceprint"], ["iris"], ["face", "embedding"]]),
        ("sensitive-attribute", true, [["ethnicity"], ["religion"], ["sexual", "orientation"], ["political", "opinion"], ["union", "membership"], ["gender"], ["race", "ethnicity"]]),
        ("contact", false, [["email"], ["e", "mail"], ["phone"], ["telephone"], ["telefone"], ["celular"], ["mobile", "number"], ["mobile", "phone"], ["whatsapp"], ["msisdn"]]),
        ("birth", false, [["birthdate"], ["birthday"], ["dob"], ["date", "of", "birth"], ["birth", "date"], ["nascimento"], ["data", "nascimento"]]),
        ("location", false, [["street"], ["postal", "code"], ["postcode"], ["zip", "code"], ["zipcode"], ["cep"], ["home", "address"], ["street", "address"], ["mailing", "address"],
            ["billing", "address"], ["shipping", "address"], ["endereco"], ["logradouro"], ["geolocation"]]),
        ("person-name", false, [["full", "name"], ["fullname"], ["first", "name"], ["firstname"], ["last", "name"], ["lastname"], ["surname"], ["sobrenome"], ["nome", "completo"], ["given", "name"], ["family", "name"]]),
    ];

    // Palavra logo após o termo sensível que indica metadado, não o valor.
    private static readonly HashSet<string> Qualifiers = new(StringComparer.Ordinal)
    {
        "length", "len", "count", "size", "max", "min", "expires", "expiry", "expiration", "expired", "ttl", "lifetime", "type", "types", "kind", "valid", "validity",
        "validation", "validator", "verified", "confirmed", "policy", "policies", "hash", "hashed", "masked", "mask", "redacted", "encrypted", "format", "regex", "pattern",
        "field", "fields", "label", "header", "enabled", "disabled", "required", "strength", "changed", "status", "provider", "service", "client", "check", "checks",
        "template", "templates", "sender", "queue", "config", "configuration", "settings", "options", "flag", "id", "ids", "endpoint", "url", "uri", "path", "route",
        "name", "prefix", "suffix", "column", "property", "placeholder", "hint", "error", "errors", "message", "exception", "attempts", "attempt", "manager",
        "handler", "factory", "store", "repository", "helper", "util", "utils", "generator", "rule", "rules", "reset", "updated", "created", "at", "on", "date", "time",
        "timestamp", "version", "source", "issuer", "audience", "scope", "scopes", "length", "digits", "complexity", "matches", "mismatch", "match", "visible", "visibility",
    };

    // Verbo/predicado antes do termo: nome de função ou booleano, não valor.
    private static readonly HashSet<string> Predicates = new(StringComparer.Ordinal)
    {
        "is", "has", "should", "can", "must", "show", "hide", "use", "uses", "require", "requires", "allow", "allows", "validate", "verify", "check", "mask", "hash",
        "encrypt", "decrypt", "redact", "send", "sent", "change", "update", "generate", "invalid", "missing", "empty", "no", "without", "with",
        "num", "number", "count", "max", "min", "on", "handle", "parse", "format", "normalize", "sanitize", "obfuscate", "anonymize", "pseudonymize", "forgot", "rotate",
        "revoke", "issue", "create", "delete", "remove", "set", "store", "save", "load", "read", "fetch", "find", "lookup", "by",
        // "cancellationToken", "nextToken", "pageToken": controle de fluxo/paginação, não credencial.
        "cancellation", "page", "pagination", "next", "continuation", "sync", "resume", "lexer", "parser", "syntax",
    };

    // Exceções de termo curto/ambíguo: só valem com palavra vizinha específica.
    private static readonly Dictionary<string, string[]> NeedsCompanion = new(StringComparer.Ordinal)
    {
        ["pin"] = ["code", "number"], ["rg"] = ["number", "numero", "cliente", "user", "usuario", "pessoa", "titular"], ["iris"] = ["scan", "template", "image"],
        ["pis"] = ["number", "numero", "pasep"], ["nis"] = ["number", "numero"], ["cookie"] = ["value", "header", "session"], ["street"] = ["address", "name", "line"],
    };

    public static Classification? Classify(string identifier)
    {
        var words = Words(identifier);
        if (words.Count == 0 || words.Count > 12) return null;
        foreach (var (category, special, patterns) in Rules)
            foreach (var pattern in patterns)
                for (var start = 0; start + pattern.Length <= words.Count; start++)
                {
                    if (!pattern.Select((word, offset) => words[start + offset] == word).All(equal => equal)) continue;
                    var end = start + pattern.Length; // primeira palavra depois do termo
                    if (end < words.Count && Qualifiers.Contains(words[end]) && !IsPairCompanion(pattern, words[end])) continue;
                    if (start > 0 && Predicates.Contains(words[start - 1])) continue;
                    if (pattern.Length == 1 && NeedsCompanion.TryGetValue(pattern[0], out var companions)
                        && !(start > 0 && companions.Contains(words[start - 1])) && !(end < words.Count && companions.Contains(words[end]))) continue;
                    return new(category, special);
                }
        return null;
    }

    // "session id", "national id", "api key": o qualificador faz parte do próprio par.
    private static bool IsPairCompanion(string[] pattern, string next) => pattern.Length > 1 && pattern[^1] == next;

    public static List<string> Words(string identifier)
    {
        var words = new List<string>();
        foreach (var part in Separators().Split(identifier))
            foreach (System.Text.RegularExpressions.Match piece in CamelPieces().Matches(part))
                if (piece.Value.Length > 0) words.Add(piece.Value.ToLowerInvariant());
        // Termos compostos comuns escritos juntos ("emailaddress" fica "email" + "address" pela regra de prefixo).
        for (var index = 0; index < words.Count; index++)
            if (words[index].Length > 5 && words[index].StartsWith("email", StringComparison.Ordinal) && words[index] != "email")
            {
                var rest = words[index]["email".Length..];
                words[index] = "email";
                words.Insert(index + 1, rest);
            }
        return words;
    }

    [GeneratedRegex(@"[^A-Za-z0-9]+")] private static partial Regex Separators();
    [GeneratedRegex(@"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")] private static partial Regex CamelPieces();
}
