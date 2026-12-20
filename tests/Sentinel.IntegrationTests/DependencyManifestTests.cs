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

    // ---------------- Maven / Gradle ----------------

    [Fact]
    public void Pom_le_parent_scopes_gestao_bom_plugins_profiles_e_propriedades()
    {
        var result = Parse("pom.xml", """
            <?xml version="1.0" encoding="UTF-8"?>
            <project xmlns="http://maven.apache.org/POM/4.0.0">
              <modelVersion>4.0.0</modelVersion>
              <parent>
                <groupId>org.springframework.boot</groupId>
                <artifactId>spring-boot-starter-parent</artifactId>
                <version>3.2.5</version>
              </parent>
              <groupId>com.example</groupId>
              <artifactId>svc</artifactId>
              <version>1.4.0</version>
              <properties>
                <jackson.version>2.17.0</jackson.version>
                <jackson.alias>${jackson.version}</jackson.alias>
              </properties>
              <dependencyManagement>
                <dependencies>
                  <dependency>
                    <groupId>software.amazon.awssdk</groupId>
                    <artifactId>bom</artifactId>
                    <version>2.25.0</version>
                    <type>pom</type>
                    <scope>import</scope>
                  </dependency>
                  <dependency>
                    <groupId>com.google.guava</groupId>
                    <artifactId>guava</artifactId>
                    <version>33.1.0-jre</version>
                  </dependency>
                </dependencies>
              </dependencyManagement>
              <dependencies>
                <dependency>
                  <groupId>com.fasterxml.jackson.core</groupId>
                  <artifactId>jackson-databind</artifactId>
                  <version>${jackson.alias}</version>
                </dependency>
                <dependency>
                  <groupId>com.google.guava</groupId>
                  <artifactId>guava</artifactId>
                </dependency>
                <dependency>
                  <groupId>org.springframework.boot</groupId>
                  <artifactId>spring-boot-starter-web</artifactId>
                </dependency>
                <dependency>
                  <groupId>${project.groupId}</groupId>
                  <artifactId>svc-core</artifactId>
                  <version>${project.version}</version>
                  <classifier>tests</classifier>
                  <scope>test</scope>
                </dependency>
                <dependency>
                  <groupId>org.example</groupId>
                  <artifactId>from-ci</artifactId>
                  <version>${revision}</version>
                </dependency>
                <dependency>
                  <groupId>org.example</groupId>
                  <artifactId>ranged</artifactId>
                  <version>[1.0,2.0)</version>
                  <scope>runtime</scope>
                </dependency>
              </dependencies>
              <build>
                <plugins>
                  <plugin>
                    <artifactId>maven-surefire-plugin</artifactId>
                    <version>3.2.5</version>
                  </plugin>
                </plugins>
              </build>
              <profiles>
                <profile>
                  <id>ci</id>
                  <dependencies>
                    <dependency>
                      <groupId>org.jacoco</groupId>
                      <artifactId>org.jacoco.agent</artifactId>
                      <version>0.8.12</version>
                      <scope>test</scope>
                    </dependency>
                  </dependencies>
                </profile>
              </profiles>
            </project>
            """);
        Assert.Empty(result.Issues);
        Assert.Equal("3.2.5", Version(result, "org.springframework.boot:spring-boot-starter-parent", "parent"));
        Assert.Equal("2.25.0", Version(result, "software.amazon.awssdk:bom", "import"));
        Assert.Equal("33.1.0-jre", Version(result, "com.google.guava:guava", "management"));
        Assert.Equal("2.17.0", Version(result, "com.fasterxml.jackson.core:jackson-databind", "compile"));
        Assert.Equal("33.1.0-jre", Version(result, "com.google.guava:guava", "compile"));
        Assert.Equal("managed", Version(result, "org.springframework.boot:spring-boot-starter-web", "compile"));
        Assert.Equal("1.4.0", Version(result, "com.example:svc-core", "test:tests"));
        Assert.Equal(ManifestParsers.Unresolved, Version(result, "org.example:from-ci"));
        Assert.Equal("[1.0,2.0)", Version(result, "org.example:ranged", "runtime"));
        Assert.Equal("3.2.5", Version(result, "org.apache.maven.plugins:maven-surefire-plugin", "plugin"));
        Assert.Equal("0.8.12", Version(result, "org.jacoco:org.jacoco.agent", "profile-test:ci"));
        Assert.All(result.Dependencies, item => Assert.True(ManifestParsers.ValidKind("Maven", item.Kind), item.Kind));
    }

    [Fact]
    public void Gradle_kotlin_le_dependencias_plataforma_mapa_variaveis_e_plugins()
    {
        var result = Parse("build.gradle.kts", """
            plugins {
                id("org.springframework.boot") version "3.2.5"
                id("io.spring.dependency-management") version "1.1.4" apply false
                kotlin("jvm") version "1.9.23"
                `java-library`
                alias(libs.plugins.detekt)
            }

            val ktorVersion = "2.3.10"
            // implementation("commented:out:1.0")

            dependencies {
                implementation(platform("org.springframework.cloud:spring-cloud-dependencies:2023.0.1"))
                implementation("io.ktor:ktor-server-core:$ktorVersion")
                implementation("org.postgresql:postgresql:42.7.3") {
                    exclude(group = "org.checkerframework")
                }
                implementation(group = "com.squareup.okhttp3", name = "okhttp", version = "4.12.0")
                implementation(kotlin("stdlib"))
                implementation(libs.jackson.databind)
                implementation(project(":core"))
                runtimeOnly("org.example:native:1.0:linux-x86_64")
                testImplementation("org.junit.jupiter:junit-jupiter")
                compileOnly("org.example:undefined:$missingVersion")
                constraints {
                    implementation("org.yaml:snakeyaml:2.2")
                }
            }
            """);
        Assert.Empty(result.Issues);
        Assert.Equal("3.2.5", Version(result, "org.springframework.boot:org.springframework.boot.gradle.plugin", "gradle-plugin"));
        Assert.Equal("1.1.4", Version(result, "io.spring.dependency-management:io.spring.dependency-management.gradle.plugin"));
        Assert.Equal("1.9.23", Version(result, "org.jetbrains.kotlin.jvm:org.jetbrains.kotlin.jvm.gradle.plugin"));
        Assert.Equal("2023.0.1", Version(result, "org.springframework.cloud:spring-cloud-dependencies", "gradle:implementation.platform"));
        Assert.Equal("2.3.10", Version(result, "io.ktor:ktor-server-core", "gradle:implementation"));
        Assert.Equal("42.7.3", Version(result, "org.postgresql:postgresql"));
        Assert.Equal("4.12.0", Version(result, "com.squareup.okhttp3:okhttp"));
        Assert.Equal("managed", Version(result, "org.jetbrains.kotlin:kotlin-stdlib"));
        Assert.Equal("1.0", Version(result, "org.example:native", "gradle:runtimeOnly.linux-x86_64"));
        Assert.Equal("managed", Version(result, "org.junit.jupiter:junit-jupiter", "gradle:testImplementation"));
        Assert.Equal(ManifestParsers.Unresolved, Version(result, "org.example:undefined"));
        Assert.DoesNotContain(result.Dependencies, item => item.Name.StartsWith("commented", StringComparison.Ordinal) || item.Name.Contains("snakeyaml", StringComparison.Ordinal));
        Assert.All(result.Dependencies, item => Assert.True(ManifestParsers.ValidKind("Maven", item.Kind), item.Kind));
    }

    [Fact]
    public void Gradle_groovy_le_notacao_curta_e_mapa_e_marca_o_que_nao_entende()
    {
        var result = Parse("build.gradle", """
            buildscript {
                dependencies {
                    classpath 'com.android.tools.build:gradle:8.3.2'
                }
            }
            ext.retrofitVersion = '2.11.0'
            dependencies {
                implementation "com.squareup.retrofit2:retrofit:${retrofitVersion}"
                api group: 'org.slf4j', name: 'slf4j-api', version: '2.0.13'
                implementation fileTree(dir: 'libs', include: ['*.jar'])
                if (useExtra) { implementation 'x:y:1' }
            }
            """);
        Assert.Equal("8.3.2", Version(result, "com.android.tools.build:gradle", "gradle:classpath"));
        Assert.Equal("2.11.0", Version(result, "com.squareup.retrofit2:retrofit"));
        Assert.Equal("2.0.13", Version(result, "org.slf4j:slf4j-api", "gradle:api"));
        Assert.Equal(2, result.Issues.Count);
    }

    [Fact]
    public void Catalogo_de_versoes_resolve_referencias_e_formas_rich()
    {
        var result = Parse("gradle/libs.versions.toml", """
            [versions]
            jackson = "2.17.0"
            okhttp = { strictly = "4.12.0" }

            [libraries]
            jackson-databind = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }
            okhttp = { group = "com.squareup.okhttp3", name = "okhttp", version.ref = "okhttp" }
            guava = "com.google.guava:guava:33.1.0-jre"
            bom-managed = { module = "org.example:managed" }

            [bundles]
            json = ["jackson-databind"]

            [plugins]
            detekt = { id = "io.gitlab.arturbosch.detekt", version = "1.23.6" }
            ksp = "com.google.devtools.ksp:1.9.23-1.0.20"
            """);
        Assert.Empty(result.Issues);
        Assert.Equal("2.17.0", Version(result, "com.fasterxml.jackson.core:jackson-databind", "catalog"));
        Assert.Equal("!!4.12.0", Version(result, "com.squareup.okhttp3:okhttp"));
        Assert.Equal("33.1.0-jre", Version(result, "com.google.guava:guava"));
        Assert.Equal("managed", Version(result, "org.example:managed"));
        Assert.Equal("1.23.6", Version(result, "io.gitlab.arturbosch.detekt:io.gitlab.arturbosch.detekt.gradle.plugin", "catalog-plugin"));
        Assert.Equal("1.9.23-1.0.20", Version(result, "com.google.devtools.ksp:com.google.devtools.ksp.gradle.plugin"));
    }

    // ---------------- NuGet / Packagist / RubyGems ----------------

    [Fact]
    public void Csproj_resolve_propriedades_versionoverride_e_gestao_central_mais_proxima()
    {
        var project = Parse("src/Api/Api.csproj", """
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup><SerilogVersion>3.1.1</SerilogVersion></PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Serilog" Version="$(SerilogVersion)" />
                <PackageReference Include="Polly" />
                <PackageReference Include="Dapper" VersionOverride="2.1.35" />
                <PackageReference Include="Missing.Central" />
                <PackageReference Include="From.Outside" Version="$(NotHere)" />
              </ItemGroup>
            </Project>
            """);
        Assert.Empty(project.Issues);
        Assert.Equal("3.1.1", Version(project, "Serilog"));
        Assert.Equal("2.1.35", Version(project, "Dapper"));
        Assert.Equal(ManifestParsers.Unresolved, Version(project, "Polly"));
        Assert.Equal(ManifestParsers.Unresolved, Version(project, "From.Outside"));

        var rootCentral = Parse("Directory.Packages.props", """
            <Project>
              <ItemGroup>
                <PackageVersion Include="Polly" Version="7.0.0" />
                <PackageVersion Include="Missing.Central" Version="1.0.0" />
              </ItemGroup>
            </Project>
            """);
        var nearestCentral = Parse("src/Directory.Packages.props", """
            <Project>
              <ItemGroup>
                <PackageVersion Include="polly" Version="8.3.1" />
                <GlobalPackageReference Include="Nerdbank.GitVersioning" Version="3.6.133" />
              </ItemGroup>
            </Project>
            """);
        Assert.Empty(rootCentral.Issues);
        Assert.Equal("3.6.133", Version(nearestCentral, "Nerdbank.GitVersioning", "GlobalPackageReference"));

        var items = project.Dependencies.Select(item => (item, "src/Api/Api.csproj"))
            .Concat(rootCentral.Dependencies.Select(item => (item, "Directory.Packages.props")))
            .Concat(nearestCentral.Dependencies.Select(item => (item, "src/Directory.Packages.props"))).ToList();
        var (resolved, unresolved) = ManifestParsers.ResolveCentralVersions(items);
        string Resolved(string name) => resolved.Single(entry => entry.File == "src/Api/Api.csproj" && entry.Item.Name == name).Item.Version;
        Assert.Equal("8.3.1", Resolved("Polly"));
        // Só o arquivo central mais próximo vale: o da raiz não completa o que falta no de src/.
        Assert.Equal(ManifestParsers.Unresolved, Resolved("Missing.Central"));
        Assert.Equal(["src/Api/Api.csproj"], unresolved);
    }

    [Fact]
    public void Packages_config_e_lido_no_formato_legado()
    {
        var result = Parse("packages.config", "<?xml version=\"1.0\"?><packages><package id=\"Newtonsoft.Json\" version=\"13.0.3\" targetFramework=\"net48\" /></packages>");
        Assert.Equal("13.0.3", Version(result, "Newtonsoft.Json", "packages.config"));
    }

    [Fact]
    public void Composer_le_require_e_ignora_requisitos_de_plataforma()
    {
        var result = Parse("composer.json", """
            {
              "require": { "php": ">=8.2", "ext-json": "*", "laravel/framework": "^11.0", "Guzzlehttp/Guzzle": "^7.8 || ^8.0" },
              "require-dev": { "phpunit/phpunit": "^11.1", "composer-runtime-api": "^2.2" }
            }
            """);
        Assert.Empty(result.Issues);
        Assert.Equal(3, result.Dependencies.Count);
        Assert.Equal("^11.0", Version(result, "laravel/framework", "require"));
        Assert.Equal("^7.8 || ^8.0", Version(result, "guzzlehttp/guzzle"));
        Assert.Equal("^11.1", Version(result, "phpunit/phpunit", "require-dev"));
    }

    [Fact]
    public void Gemfile_le_gems_grupos_opcoes_e_marca_ruby_arbitrario()
    {
        var result = Parse("Gemfile", """
            source "https://rubygems.org"
            ruby "3.3.0"
            gemspec

            gem "rails", "~> 7.1.3"
            gem 'pg', '>= 0.18', '< 2.0'
            gem "bootsnap", require: false
            gem "internal", git: "https://example.invalid/internal.git", branch: "main"
            gem "shared", path: "../shared"
            gem "rspec-rails", group: [:development, :test]

            group :development, :test do
              gem "debug", platforms: %i[ mri windows ]
            end

            platforms :jruby do
              gem "activerecord-jdbc-adapter"
            end

            if ENV["EXTRA"]
              gem "extra"
            end
            """);
        Assert.Equal("~> 7.1.3", Version(result, "rails", "default"));
        Assert.Equal(">= 0.18, < 2.0", Version(result, "pg"));
        Assert.Equal("*", Version(result, "bootsnap"));
        Assert.Equal("vcs", Version(result, "internal"));
        Assert.Equal("local", Version(result, "shared"));
        Assert.Equal("group:development.test", Assert.Single(result.Dependencies, item => item.Name == "rspec-rails").Kind);
        Assert.Equal("group:development.test", Assert.Single(result.Dependencies, item => item.Name == "debug").Kind);
        Assert.Equal("default", Assert.Single(result.Dependencies, item => item.Name == "activerecord-jdbc-adapter").Kind);
        // "if" e o "end" que o fecha não são DSL do Bundler.
        Assert.Equal(2, result.Issues.Count);
    }

    [Fact]
    public void Gemspec_le_dependencias_de_execucao_e_desenvolvimento()
    {
        var result = Parse("svc.gemspec", """
            Gem::Specification.new do |spec|
              spec.name = "svc"
              spec.add_dependency "rack", "~> 3.0"
              spec.add_runtime_dependency("concurrent-ruby", ">= 1.2", "< 2")
              spec.add_development_dependency "rake"
            end
            """);
        Assert.Empty(result.Issues);
        Assert.Equal("~> 3.0", Version(result, "rack", "gemspec-runtime"));
        Assert.Equal(">= 1.2, < 2", Version(result, "concurrent-ruby", "gemspec-runtime"));
        Assert.Equal("*", Version(result, "rake", "gemspec-development"));
    }

    // ---------------- arquivos de lock ----------------

    [Fact]
    public void Package_lock_v3_agrega_versoes_ignora_raiz_workspace_e_link()
    {
        var result = Parse("package-lock.json", """
            {
              "name": "svc", "lockfileVersion": 3,
              "packages": {
                "": { "name": "svc", "version": "1.0.0" },
                "node_modules/express": { "version": "4.19.2" },
                "node_modules/debug": { "version": "4.3.4" },
                "node_modules/express/node_modules/debug": { "version": "2.6.9" },
                "node_modules/@types/node": { "version": "20.12.7", "dev": true },
                "node_modules/jest": { "version": "29.7.0", "dev": true },
                "node_modules/local-lib": { "resolved": "packages/local-lib", "link": true },
                "packages/local-lib": { "version": "0.0.1" }
              }
            }
            """);
        Assert.Empty(result.Issues);
        Assert.Equal("2.6.9 | 4.3.4", Version(result, "debug", "lock"));
        Assert.Equal("4.19.2", Version(result, "express", "lock"));
        Assert.Equal("20.12.7", Version(result, "@types/node", "lock-dev"));
        Assert.DoesNotContain(result.Dependencies, item => item.Name is "svc" or "local-lib");
        Assert.All(result.Dependencies, item => Assert.True(ManifestParsers.ValidKind("npm", item.Kind), item.Kind));
    }

    [Fact]
    public void Yarn_lock_classico_e_berry_e_pnpm_lock()
    {
        var classic = Parse("yarn.lock", "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.24.0\":\n  version \"7.24.4\"\n  resolved \"https://registry.example.invalid/x.tgz\"\n\nlodash@^4.17.21:\n  version \"4.17.21\"\n");
        Assert.Equal("7.24.4", Version(classic, "@babel/core", "lock"));
        Assert.Equal("4.17.21", Version(classic, "lodash", "lock"));

        var berry = Parse("yarn.lock", "__metadata:\n  version: 8\n\n\"lodash@npm:^4.17.21\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n\n\"svc@workspace:.\":\n  version: 0.0.0-use.local\n");
        Assert.Equal("4.17.21", Version(berry, "lodash", "lock"));
        Assert.DoesNotContain(berry.Dependencies, item => item.Name == "svc");

        var pnpm = Parse("pnpm-lock.yaml", """
            lockfileVersion: '9.0'
            packages:
              '@scope/a@1.2.3':
                resolution: {integrity: sha512-abc}
              b@2.0.0(react@18.2.0):
                resolution: {integrity: sha512-def}
            snapshots:
              b@2.0.0(react@18.2.0): {}
            """);
        Assert.Empty(pnpm.Issues);
        Assert.Equal("1.2.3", Version(pnpm, "@scope/a", "lock"));
        Assert.Equal("2.0.0", Version(pnpm, "b", "lock"));
    }

    [Fact]
    public void Locks_python_rust_php_nuget_e_ruby()
    {
        var pipfile = Parse("Pipfile.lock", """{"_meta":{},"default":{"Flask":{"version":"==2.2.2","hashes":["sha256:x"]},"svc":{"path":".","editable":true}},"develop":{"pytest":{"version":"==8.1.1"}}}""");
        Assert.Equal("2.2.2", Version(pipfile, "flask", "lock"));
        Assert.Equal("8.1.1", Version(pipfile, "pytest", "lock-dev"));
        Assert.DoesNotContain(pipfile.Dependencies, item => item.Name == "svc");

        var poetry = Parse("poetry.lock", "[[package]]\nname = \"Requests\"\nversion = \"2.31.0\"\n\n[package.dependencies]\nidna = \">=2.5\"\n\n[[package]]\nname = \"idna\"\nversion = \"3.7\"\n\n[package.dependencies]\n\n[metadata]\nlock-version = \"2.0\"\n");
        Assert.Empty(poetry.Issues);
        Assert.Equal("2.31.0", Version(poetry, "requests", "lock"));
        Assert.Equal("3.7", Version(poetry, "idna", "lock"));

        var cargo = Parse("Cargo.lock", "version = 3\n\n[[package]]\nname = \"svc\"\nversion = \"0.1.0\"\ndependencies = [\"serde\"]\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n");
        Assert.Equal("1.0.200", Version(cargo, "serde", "lock"));
        Assert.DoesNotContain(cargo.Dependencies, item => item.Name == "svc");

        var composer = Parse("composer.lock", """{"packages":[{"name":"laravel/framework","version":"v11.5.0"}],"packages-dev":[{"name":"phpunit/phpunit","version":"11.1.3"}]}""");
        Assert.Equal("v11.5.0", Version(composer, "laravel/framework", "lock"));
        Assert.Equal("11.1.3", Version(composer, "phpunit/phpunit", "lock-dev"));

        var nuget = Parse("packages.lock.json", """{"version":1,"dependencies":{"net8.0":{"Serilog":{"type":"Direct","resolved":"3.1.1"},"Core":{"type":"Project"}},"net48":{"serilog":{"type":"Direct","resolved":"2.12.0"}}}}""");
        Assert.Equal("2.12.0 | 3.1.1", Version(nuget, "Serilog", "lock"));
        Assert.DoesNotContain(nuget.Dependencies, item => item.Name == "Core");

        var gems = Parse("Gemfile.lock", "GIT\n  remote: https://example.invalid/internal.git\n  revision: abc\n  specs:\n    internal (0.1.0)\n\nPATH\n  remote: .\n  specs:\n    svc (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.10)\n    rails (7.1.3)\n      rack (>= 2.2.4)\n\nPLATFORMS\n  ruby\n");
        Assert.Equal("3.0.10", Version(gems, "rack", "lock"));
        Assert.Equal("7.1.3", Version(gems, "rails", "lock"));
        Assert.Equal("vcs", Version(gems, "internal", "lock"));
        Assert.DoesNotContain(gems.Dependencies, item => item.Name == "svc");
    }
}
