namespace Sentinel.Contracts;

// Contrato de plugin (ADR-0003): manifesto declarativo versionado, lido de um arquivo
// YAML (sentinel.dev/v1). A declaração de capacidades não concede acesso — só descreve o
// que o plugin solicita; quem decide o que é permitido é o host (PluginRegistry), não o
// próprio plugin.
public sealed class PluginManifest
{
    public string ApiVersion { get; set; } = string.Empty;
    public string Kind { get; set; } = string.Empty;
    public PluginManifestMetadata Metadata { get; set; } = new();
    public PluginManifestSpec Spec { get; set; } = new();
}

public sealed class PluginManifestMetadata
{
    public string Id { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
}

public sealed class PluginManifestSpec
{
    public string Type { get; set; } = string.Empty;
    public string ContractVersion { get; set; } = string.Empty;
    public string Mode { get; set; } = string.Empty;
    // default: roda nas auditorias do seu modo; explicit: só quando a auditoria o nomeia em
    // AdditionalPlugins (plugins pesados, como o DAST, que o operador escolhe de propósito).
    public string Activation { get; set; } = "default";
    public List<string> Controls { get; set; } = [];
    public PluginManifestCapabilities Capabilities { get; set; } = new();
    public PluginManifestResources Resources { get; set; } = new();
    public List<string> Permissions { get; set; } = [];
    public PluginManifestExecution Execution { get; set; } = new();
    public string RiskClass { get; set; } = string.Empty;
}

public sealed class PluginManifestCapabilities
{
    // "false" ou "scoped-egress", conforme Plugins.md.
    public string Network { get; set; } = "false";
    public bool SourceRead { get; set; }
    public bool ArtifactWrite { get; set; }
    // Same-project, same-origin verified contract; no source archive or credential access.
    public bool OpenApiRead { get; set; }
    public PluginManifestGateway Gateway { get; set; } = new();
}

public sealed class PluginManifestResources
{
    public int TimeoutSeconds { get; set; } = 10;
    public int MemoryMiB { get; set; } = 128;
    public double Cpus { get; set; } = 0.5;
    public int Pids { get; set; } = 64;
    public int TmpfsMiB { get; set; } = 16;
    // V42: tamanho máximo (em caracteres) do resultado JSON que o plugin pode devolver. O padrão
    // cobre plugins comuns; inventários grandes (OpenAPI com milhares de operações) pedem mais.
    public int ResultBytes { get; set; } = 262_144;
}

public sealed class PluginManifestExecution
{
    // The host applies its approved runtime; process mode is development-only.
    public string Isolation { get; set; } = "container";
}

// Limites máximos que o host concede a QUALQUER plugin, independentemente do que o manifesto
// pedir. O manifesto declara; o host impõe (e o schema recusa pedidos acima disto).
public static class GatewayLimits
{
    public const int MaxBodyBytes = 262_144;
    public const int MaxHeaderCount = 128;
    public const int MaxHeaderValueLength = 4_096;
    public const int MaxHeaderBytes = 32_768;
    public const int MaxRequests = 200;
    // Autenticações por plugin: 10 para todos os fluxos, até 202 só para AUTH-BRUTE-01 na conta de laboratório
    // (accountLockoutCheck: até 200 tentativas erradas + referência + controle), conferido pelo PluginRegistry.
    public const int MaxLoginRequests = 202;
    public const int DefaultMaxLoginRequests = 10;
    // V41: escrita governada. Corpo de requisição e orçamento próprio de requisições mutáveis.
    public const int MaxRequestBodyBytes = 1_048_576;
    public const int MaxWriteRequests = 200;
    public const int MaxRequestHeaderValueLength = 16_384;
    public static readonly string[] AllowedMethods = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];
    public static readonly string[] WriteMethods = ["POST", "PUT", "PATCH", "DELETE"];
    // Tipos de conteúdo aceitos no corpo (a parte antes de ";"); nenhum outro atravessa o gateway.
    public static readonly string[] AllowedContentTypes = ["application/json", "application/xml", "application/x-www-form-urlencoded", "text/plain", "multipart/form-data", "application/octet-stream"];
}

// Capacidades de gateway por plugin (spec.capabilities.gateway). Os padrões reproduzem o
// comportamento anterior à V38: um plugin que não declara nada continua recebendo só status
// e até 32 cabeçalhos de 512 caracteres, sem corpo, restrito ao caminho exato do alvo e a 8
// requisições. Pedir mais é explícito, auditável e limitado por GatewayLimits.
public sealed class PluginManifestGateway
{
    // none: sem identidade; primary: identidade primária do cenário autenticado;
    // dual: também a secundária (cenários entre duas identidades).
    public string Identity { get; set; } = "none";
    public int BodyBytes { get; set; }
    public int HeaderCount { get; set; } = 32;
    public int HeaderValueLength { get; set; } = 512;
    public int HeaderBytes { get; set; } = 8_000;
    public bool ArbitraryPaths { get; set; }
    public int MaxRequests { get; set; } = 8;
    // V39: cabeçalhos de requisição que o plugin pode enviar (subconjunto de RuntimeLimits.AllowedRequestHeaders)
    // e quantos por requisição. O padrão é o comportamento anterior.
    public List<string> RequestHeaders { get; set; } = ["Origin", "Host", "X-Forwarded-Host", "Authorization"];
    public int RequestHeaderCount { get; set; } = 4;
    // V41: tamanho máximo de CADA valor de cabeçalho de requisição (fuzz de cabeçalho exige valores grandes).
    public int RequestHeaderValueLength { get; set; } = 512;
    // Entrega nome e atributos de Set-Cookie (valor sempre redigido pelo gateway).
    public bool CookieAttributes { get; set; }
    // V41: métodos HTTP que o plugin pode usar (padrão só GET), tamanho máximo do corpo de
    // requisição, tipos de conteúdo permitidos e orçamento de requisições MUTÁVEIS
    // (POST/PUT/PATCH/DELETE), separado do orçamento geral. Declarar não concede: o escopo
    // autorizado precisa liberar o método e a auditoria precisa ser ativa e confirmada.
    public List<string> Methods { get; set; } = ["GET"];
    public int RequestBodyBytes { get; set; }
    public List<string> RequestContentTypes { get; set; } = [];
    public int WriteRequests { get; set; }
    // V43: entrega cabeçalhos de resposta a plugins em sessão autenticada (valores que contenham a
    // credencial viram <redacted>). Padrão false: só status e tempo.
    public bool AuthenticatedResponseHeaders { get; set; }
    // V47: permite UM GET sem corpo e sem credencial na contraparte http://host:80 do alvo HTTPS (mesmo
    // host, caminho e query), sem seguir redirecionamento, registrado na trilha da execução. Serve ao
    // TLS-01 (redirecionamento http→https). Nunca vale em auditoria autenticada.
    public bool PlainHttpCounterpart { get; set; }
    // V50: metadados estruturais do JWT já usado pelo gateway em authenticated-lab (alg, presença de kid,
    // nomes de claims, exp/iat/nbf numéricos) — nunca o token nem o valor das claims. Serve ao AUTH-JWT-02.
    public bool TokenMetadata { get; set; }
    // Session workflows keep credentials and identity assertions inside the host.
    public bool LogoutCheck { get; set; }
    public bool RefreshCheck { get; set; }
    // AUTH-ENUM-01 (parcial): o host executa autenticação de referência, pares de tentativas com
    // senha sintética inválida para um identificador conhecido e outro declarado inexistente, e um
    // controle final. Entrega só observações tipadas (status, contagens, igualdade booleana do campo
    // de erro escalar) — nunca nomes, senhas, tokens, corpos ou fingerprints.
    public bool EnumerationCheck { get; set; }
    // AUTH-SES-03 (parcial): logout global dirigido pelo host com duas sessões independentes da mesma
    // identidade e um controle novo; tokens e identidade nunca chegam ao plugin.
    public bool GlobalLogoutCheck { get; set; }
    // AUTH-BRUTE-01 (conta real de laboratório): o host verifica a identidade de referência, envia uma série
    // de logins com senhas aleatórias erradas para o MESMO usuário configurado, observa bloqueio/limitação
    // (423/429/Retry-After) e confirma com o login real se a conta seguiu utilizável. Só contagens e status
    // chegam ao plugin — nunca usuário, senhas, tokens ou corpos.
    public bool AccountLockoutCheck { get; set; }
    public int LoginRequests { get; set; } = 1;
}

// V39: limites do host para recursos de container e cabeçalhos de requisição que um manifesto
// pode pedir. Como em GatewayLimits, o manifesto declara e o host impõe.
public static class RuntimeLimits
{
    public const int MaxMemoryMiB = 2_048;
    public const double MaxCpus = 2;
    public const int MaxPids = 512;
    public const int MaxTmpfsMiB = 512;
    public const int MinResultBytes = 32_000;
    public const int MaxResultBytes = 16_777_216;
    public const int MaxRequestHeaders = 16;
    // Únicos cabeçalhos de requisição que algum plugin pode pedir; Cookie fica de fora de
    // propósito (os valores de cookie são redigidos pelo gateway e nunca reenviados).
    public static readonly string[] AllowedRequestHeaders =
        ["Origin", "Host", "X-Forwarded-Host", "Authorization", "Accept", "Accept-Language", "Cache-Control", "Pragma", "Referer", "User-Agent", "If-Modified-Since", "If-None-Match", "Content-Type"];
}
