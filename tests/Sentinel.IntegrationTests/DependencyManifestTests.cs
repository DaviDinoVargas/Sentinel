using System.Text.Json.Nodes;
using Sentinel.PluginHost.Checks;

namespace Sentinel.IntegrationTests;

// V61: adaptadores de manifestos de dependências declaradas (SRC-INV-01 / SUP-06). Testes de unidade, sem
// container: leitor TOML e adaptadores por ecossistema, incluindo o que NÃO pode ser exportado.
public sealed class DependencyManifestTests
{
    private static ManifestParsers.Result Parse(string path, string content)
    {
        var adapter = ManifestParsers.AdapterFor(path);
        Assert.NotNull(adapter);
        return adapter!(content);
    }

    private static string Version(ManifestParsers.Result result, string name, string? kind = null) =>
        Assert.Single(result.Dependencies, item => item.Name == name && (kind is null || item.Kind == kind)).Version;

    // ---------------- TOML ----------------

    [Fact]
    public void Toml_le_tabelas_arrays_multilinha_inline_e_strings()
    {
        var toml = TomlSubset.Parse(""""
            # comentário
            title = "a \"b\" \u00e9"
            literal = 'C:\path'
            multi = """
            linha 1
            linha 2"""
            [tool.poetry.dependencies]
            python = "^3.11"
            requests = { version = "^2.31", extras = ["socks"] }
            "quoted.name" = "1.0"
            [[bin]]
            name = "a"
            [bin.meta]
            x = 1
            [[bin]]
            name = "b"
            [bin.meta]
            x = 2
            [deps]
            list = [
              "one", # comentário dentro do array
              "two",
            ]
            date = 1979-05-27 07:32:00
            """");
        Assert.Equal("a \"b\" é", toml["title"]!.GetValue<string>());
        Assert.Equal(@"C:\path", toml["literal"]!.GetValue<string>());
        Assert.Equal("linha 1\nlinha 2", toml["multi"]!.GetValue<string>());
        Assert.Equal("^2.31", toml["tool"]!["poetry"]!["dependencies"]!["requests"]!["version"]!.GetValue<string>());
        Assert.NotNull(toml["tool"]!["poetry"]!["dependencies"]!["quoted.name"]);
        Assert.Equal(2, toml["bin"]!.AsArray().Count);
        Assert.Equal("2", toml["bin"]![1]!["meta"]!["x"]!.GetValue<string>());
        Assert.Equal(2, toml["deps"]!["list"]!.AsArray().Count);
        Assert.Equal("1979-05-27 07:32:00", toml["deps"]!["date"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("a = 1\na = 2")]
    [InlineData("[t]\nx = 1\n[t]\ny = 2")]
    [InlineData("a = { x = 1 }\n[a]\ny = 2")]
    [InlineData("a = \"sem fim")]
    [InlineData("a = 1 b = 2")]
    [InlineData("a = [1, 2")]
    [InlineData("a = \"\\q\"")]
    [InlineData("a = []\n[[a]]\nx = 1")]
    public void Toml_ambiguo_ou_invalido_falha_em_vez_de_escolher(string content)
        => Assert.ThrowsAny<FormatException>(() => TomlSubset.Parse(content));

    // ---------------- PyPI ----------------

    [Fact]
    public void Requirements_le_especificadores_marcadores_hash_vcs_e_ignora_opcoes()
    {
        var result = Parse("requirements.txt", """
            # pinned
            --index-url https://example.invalid/simple
            Flask==2.2.2 \
                --hash=sha256:0123456789abcdef
            requests[socks] >= 2.0, < 3 ; python_version >= "3.8"
            Django_Rest.Framework
            git+https://example.invalid/org/repo.git@v1#egg=internal-lib
            -e git+https://example.invalid/org/editable.git#egg=Editable_Pkg
            -e .
            pkg @ https://example.invalid/pkg-1.0.tar.gz
            -c constraints.txt
            """);
        Assert.Empty(result.Issues);
        Assert.Equal("==2.2.2", Version(result, "flask"));
        Assert.Equal(">=2.0,<3", Version(result, "requests"));
        Assert.Equal("*", Version(result, "django-rest-framework"));
        Assert.Equal("vcs", Version(result, "internal-lib"));
        Assert.Equal("vcs", Version(result, "editable-pkg"));
        Assert.Equal("url", Version(result, "pkg"));
        Assert.All(result.Dependencies, item => Assert.Equal("requirements", item.Kind));
        Assert.DoesNotContain(result.Dependencies, item => item.Version.Contains("example.invalid", StringComparison.Ordinal));
    }

    [Fact]
    public void Requirements_inclusao_e_devolvida_e_linha_sem_nome_e_problema()
    {
        var result = Parse("requirements/prod.txt", "-r base.txt\n--requirement=../shared.txt\n./vendor/local-pkg\n-r https://example.invalid/r.txt\n");
        Assert.Equal(["base.txt", "../shared.txt"], result.Includes);
        Assert.Equal(2, result.Issues.Count);
        Assert.Empty(result.Dependencies);
    }

    [Theory]
    [InlineData("requirements.txt", true)]
    [InlineData("requirements-dev.txt", true)]
    [InlineData("dev-requirements.in", true)]
    [InlineData("requirements/base.txt", true)]
    [InlineData("requirements/constraints.txt", false)]
    [InlineData("docs/notes.txt", false)]
    [InlineData("requirementsfoo.txt", false)]
    public void Arquivo_de_requisitos_e_reconhecido_pelo_nome_ou_pasta(string path, bool expected)
        => Assert.Equal(expected, ManifestParsers.IsRequirementsFile(path));

    [Fact]
    public void Pyproject_le_pep621_grupos_poetry_e_pdm()
    {
        var result = Parse("pyproject.toml", """
            [project]
            name = "svc"
            dependencies = ["fastapi>=0.110", "pydantic[email]~=2.6"]
            [project.optional-dependencies]
            test = ["pytest==8.1.1"]
            [dependency-groups]
            lint = ["ruff", { include-group = "test" }]
            [tool.poetry.dependencies]
            python = "^3.11"
            httpx = "^0.27"
            internal = { git = "https://example.invalid/internal.git", tag = "v1" }
            local-lib = { path = "../lib", develop = true }
            numpy = [
              { version = "<1.25", python = "<3.9" },
              { version = "^1.26", python = ">=3.9" },
            ]
            [tool.poetry.group.dev.dependencies]
            mypy = "1.9.0"
            [tool.pdm.dev-dependencies]
            docs = ["mkdocs>=1.5"]
            """);
        Assert.Empty(result.Issues);
        Assert.Equal(">=0.110", Version(result, "fastapi", "project"));
        Assert.Equal("~=2.6", Version(result, "pydantic", "project"));
        Assert.Equal("==8.1.1", Version(result, "pytest", "optional:test"));
        Assert.Equal("*", Version(result, "ruff", "group:lint"));
        Assert.Equal("^0.27", Version(result, "httpx", "poetry"));
        Assert.Equal("vcs", Version(result, "internal", "poetry"));
        Assert.Equal("local", Version(result, "local-lib", "poetry"));
        Assert.Equal("<1.25 || ^1.26", Version(result, "numpy", "poetry"));
        Assert.Equal("1.9.0", Version(result, "mypy", "poetry-group:dev"));
        Assert.Equal(">=1.5", Version(result, "mkdocs", "pdm-dev:docs"));
        Assert.DoesNotContain(result.Dependencies, item => item.Name == "python");
        Assert.All(result.Dependencies, item => Assert.True(ManifestParsers.ValidKind("PyPI", item.Kind), item.Kind));
    }

    [Fact]
    public void Pyproject_com_dependencias_dinamicas_e_marcado_incompleto()
    {
        var result = Parse("pyproject.toml", "[project]\nname = \"x\"\ndynamic = [\"dependencies\"]\n");
        Assert.Single(result.Issues);
        Assert.Empty(result.Dependencies);
    }

    [Fact]
    public void Pipfile_le_pacotes_e_referencias_sem_exportar_url()
    {
        var result = Parse("Pipfile", """
            [[source]]
            url = "https://example.invalid/simple"
            name = "private"
            [packages]
            Flask = "==2.2.2"
            requests = "*"
            internal = { git = "https://example.invalid/i.git", ref = "main" }
            local = { path = ".", editable = true }
            [dev-packages]
            pytest = { version = ">=8", extras = ["cov"] }
            [requires]
            python_version = "3.11"
            """);
        Assert.Empty(result.Issues);
        Assert.Equal("==2.2.2", Version(result, "flask", "packages"));
        Assert.Equal("*", Version(result, "requests", "packages"));
        Assert.Equal("vcs", Version(result, "internal", "packages"));
        Assert.Equal("local", Version(result, "local", "packages"));
        Assert.Equal(">=8", Version(result, "pytest", "dev-packages"));
    }

    [Theory]
    [InlineData("Flask", "flask")]
    [InlineData("zope.interface", "zope-interface")]
    [InlineData("Django__Rest--Framework", "django-rest-framework")]
    public void Nome_pypi_e_normalizado_pela_pep_503(string raw, string expected)
        => Assert.Equal(expected, ManifestParsers.NormalizePyPi(raw));

    [Theory]
    [InlineData("https://user:token@example.invalid/x")]
    [InlineData("../relative/path")]
    [InlineData("1.0\nnext")]
    public void Versao_com_url_caminho_ou_controle_nao_e_exportada(string raw)
        => Assert.Equal(ManifestParsers.NotExported, ManifestParsers.SafeVersion(raw));

    // ---------------- Go ----------------

    [Fact]
    public void GoMod_le_require_indireto_replace_e_ignora_diretivas_sem_dependencia()
    {
        var result = Parse("go.mod", """
            module example.com/svc

            go 1.22
            toolchain go1.22.3

            require github.com/gin-gonic/gin v1.9.1

            require (
            	github.com/Azure/azure-sdk-for-go v68.0.0+incompatible
            	golang.org/x/net v0.0.0-20231011162143-2f2b3a1e7f3c // indirect
            	example.com/forked v1.0.0
            	example.com/local v0.1.0
            	example.com/pinned v1.2.0
            )

            replace example.com/forked => example.org/fork v1.0.5
            replace example.com/local => ../local
            replace example.com/pinned v1.2.0 => example.com/pinned v1.2.1

            exclude golang.org/x/net v0.1.0
            retract v0.9.0
            """);
        Assert.Empty(result.Issues);
        Assert.Equal("v1.9.1", Version(result, "github.com/gin-gonic/gin", "require"));
        Assert.Equal("v68.0.0+incompatible", Version(result, "github.com/Azure/azure-sdk-for-go"));
        Assert.Equal("require-indirect", Assert.Single(result.Dependencies, item => item.Name == "golang.org/x/net").Kind);
        Assert.Equal("replaced", Version(result, "example.com/forked", "require"));
        Assert.Equal("v1.0.5", Version(result, "example.org/fork", "replace"));
        Assert.Equal("local", Version(result, "example.com/local"));
        Assert.Equal("=>v1.2.1", Version(result, "example.com/pinned"));
        Assert.All(result.Dependencies, item => Assert.True(ManifestParsers.ValidKind("Go", item.Kind), item.Kind));
    }

    [Theory]
    [InlineData("require (\n\texample.com/a v1.0.0\n")]
    [InlineData("require example.com/a 1.0\n")]
    [InlineData("unknown example.com/a\n")]
    [InlineData("tool example.com/cmd/gen\n")]
    public void GoMod_incompleto_ou_desconhecido_e_marcado(string content)
        => Assert.NotEmpty(Parse("go.mod", "module example.com/x\n" + content).Issues);

    // ---------------- crates.io ----------------

    [Fact]
    public void Cargo_le_secoes_alvos_renomeacao_workspace_e_referencias()
    {
        var result = Parse("Cargo.toml", """
            [package]
            name = "svc"
            version = "0.1.0"

            [dependencies]
            serde = { version = "1.0", features = ["derive"] }
            tokio = "1.37"
            web = { package = "actix-web", version = "4" }
            internal = { git = "https://example.invalid/internal.git", branch = "main" }
            shared = { path = "../shared" }
            common = { workspace = true }

            [dependencies.reqwest]
            version = "0.12"
            default-features = false

            [dev-dependencies]
            proptest = "1"

            [build_dependencies]
            cc = "1.0"

            [target.'cfg(windows)'.dependencies]
            winapi = "0.3"

            [target."cfg(target_os = \"linux\")".dependencies]
            nix = "0.28"

            [workspace.dependencies]
            anyhow = "1"
            """);
        Assert.Empty(result.Issues);
        Assert.Equal("1.0", Version(result, "serde", "dependencies"));
        Assert.Equal("4", Version(result, "actix-web", "dependencies"));
        Assert.DoesNotContain(result.Dependencies, item => item.Name == "web");
        Assert.Equal("vcs", Version(result, "internal"));
        Assert.Equal("local", Version(result, "shared"));
        Assert.Equal("workspace", Version(result, "common"));
        Assert.Equal("0.12", Version(result, "reqwest"));
        Assert.Equal("1", Version(result, "proptest", "dev-dependencies"));
        Assert.Equal("1.0", Version(result, "cc", "build-dependencies"));
        Assert.Equal("target-dependencies:cfg-windows", Assert.Single(result.Dependencies, item => item.Name == "winapi").Kind);
        Assert.Equal("target-dependencies:cfg-target_os-linux", Assert.Single(result.Dependencies, item => item.Name == "nix").Kind);
        Assert.Equal("1", Version(result, "anyhow", "workspace"));
        Assert.All(result.Dependencies, item => Assert.True(ManifestParsers.ValidKind("crates.io", item.Kind), item.Kind));
    }
}
