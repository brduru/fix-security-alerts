# Atualização por ecossistema

Rode sempre na pasta do manifesto (`manifest_dir` do `alerts.json`). Em monorepo npm/yarn/pnpm com workspaces, rode na pasta onde está o lockfile. No Maven e no Gradle, rode na raiz do build (reactor / `settings.gradle`).

Os valores de `ecosystem` vêm do GitHub: `npm`, `pip`, `go`, `nuget`, `maven` (Maven **e** Gradle), `rubygems`, `composer`, `rust`, `actions`, `pub`, `swift` e `erlang`.

Ordem de preferência em todos os ecossistemas:

1. atualizar dentro da faixa;
2. subir o pai;
3. pin/override/constraint.

Major de dependência direta fica por último, e sempre sinalizado no PR.

- [.NET / NuGet](#net--nuget)
- [Java: Maven](#java-maven)
- [Java: Gradle](#java-gradle)
- [npm](#npm-package-lockjson) · [yarn](#yarn-yarnlock) · [pnpm](#pnpm-pnpm-lockyaml)
- [Python](#python-poetry-poetrylock) · [Go](#go-gomod) · [Rust](#rust-cargolock) · [Ruby](#ruby-gemfilelock) · [PHP](#php-composerlock) · [GitHub Actions](#github-actions-ecosystem-actions)

---

## .NET / NuGet

O `secfix.py verify` resolve o grafo assim:
1. roda `dotnet restore` em cada projeto coberto pelo manifesto;
2. lê o `packages.lock.json`, se existir;
3. senão, roda `dotnet list package --include-transitive --format json`.

A saída mostra **projeto, target framework e se é direta ou transitiva**. Um alerta em `Directory.Packages.props` ou numa pasta cobre todos os projetos (`.csproj`, `.fsproj`, `.vbproj`) abaixo dela. Use `--no-restore` se já restaurou.

**Quem puxa o pacote:**
```bash
dotnet nuget why <projeto-ou-sln> <Pacote>      # mostra o caminho até o pacote, por framework
dotnet list <projeto> package --include-transitive
```

**Onde fica a versão.** Procure nesta ordem:
1. `Directory.Packages.props` com `<ManagePackageVersionsCentrally>true` (CPM): a versão está em `<PackageVersion Include="X" Version="..."/>`, e o `.csproj` só tem `<PackageReference Include="X" />`;
2. `Directory.Build.props`/`.targets`: às vezes guarda versões em properties (`$(NewtonsoftVersion)`);
3. o próprio `.csproj`: `<PackageReference Include="X" Version="..."/>`, às vezes dentro de `<ItemGroup Condition="'$(TargetFramework)'=='net48'">`;
4. `packages.config`: só em projeto .NET Framework legado.

**Direto:**
```bash
dotnet add <projeto> package <Pacote> --version <versão>
```
Funciona com e sem CPM. Com CPM, ele atualiza o `<PackageVersion>` no `Directory.Packages.props`, mas não imprime a linha "atualizada" no log, e **apaga a quebra de linha final** do `.props` (o diff mostra `\ No newline at end of file`). Confira sempre o `git diff` e devolva a quebra de linha (`echo >> Directory.Packages.props`) se ela sumiu. Se a versão vem de uma property, edite a property.

**Transitivo:**
1. **Suba o pai.** Use `dotnet nuget why` para achar o pai e `dotnet add <projeto> package <Pai> --version <v>`. Exemplo testado: subir `Microsoft.Data.SqlClient` 5.1.0 → 5.1.9 corrige o `Azure.Identity` e o `System.IdentityModel.Tokens.Jwt` transitivos. A 5.1.3, que é o mínimo do alerta do próprio SqlClient, ainda traz `Azure.Identity` 1.7.0.

   Para achar a versão do pai: liste as versões com `dotnet package search <Pai> --exact-match` (SDK 8.0.2xx+), aplique a candidata e rode `dotnet nuget why <projeto> <Transitivo>` e o `secfix.py verify --package <Transitivo>`. Decida antes do commit, olhando todos os grupos que o pai puxa.
2. **Pin do transitivo:**
   - **sem CPM:** adicione o pacote como referência direta na versão corrigida, com um comentário:
     ```xml
     <!-- pin de segurança: GHSA-xxxx; remover quando <Pai> trouxer >= <v> -->
     <PackageReference Include="Azure.Identity" Version="1.11.4" />
     ```
   - **com CPM:** ligue o transitive pinning e declare a versão:
     ```xml
     <PropertyGroup><CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled></PropertyGroup>
     <ItemGroup><PackageVersion Include="Azure.Identity" Version="1.11.4" /></ItemGroup>
     ```

**Lock file (`packages.lock.json`):**
- Com `RestorePackagesWithLockFile`, o `dotnet add package` e o `dotnet restore` regeneram o lock. Commite o lock junto.
- Se o CI usa `--locked-mode` (ou `RestoreLockedMode`), o lock **precisa** estar no commit.
- Para forçar a regeneração: `dotnet restore --force-evaluate`.

**Multi-targeting:**
- O `verify` lista por framework (`[net8.0]`, `[net48]`).
- Versões diferentes por `Condition` precisam ser corrigidas em cada `ItemGroup`.

**`packages.config` (.NET Framework):**
- O `verify` lê o arquivo direto.
- Para atualizar: troque a versão no `packages.config` **e** os `HintPath` (`..\packages\Nome.Versão\lib\...`) no `.csproj`, ou use `nuget update` no Windows.
- No Linux/macOS, `dotnet build` não restaura `packages.config`. Se não houver como validar, pare e pergunte.

**SDK e feeds:**
- **`global.json`:** se fixar um SDK que não está instalado, o `toolchain` acusa. Não mude o `global.json` para contornar; pergunte ao usuário.
- **Feeds privados (`nuget.config` com `packageSourceCredentials`, Azure Artifacts…):** se o restore falhar com 401/403, pare e peça ao usuário para autenticar. Não escreva credenciais.

**Verificação nativa:**
```bash
python3 <skill>/scripts/secfix.py dotnet-audit --label before|after
```
Ele usa `dotnet list package --vulnerable --include-transitive` em todos os projetos.

O `restore` também emite avisos `NU1901`–`NU1904` para pacotes vulneráveis. Se o projeto usa `TreatWarningsAsErrors`, esses avisos podem quebrar o build já na linha de base: registre, não suprima.

**Build/teste:**
```bash
dotnet restore
dotnet build --no-restore
dotnet test --no-build
```
Rode na `.sln`/`.slnx` se houver.

---

## Java: Maven

O `verify` roda `maven-dependency-plugin:3.8.1:list` na raiz do reactor (o `pom.xml` mais alto). Usa o `./mvnw` se existir, senão o `mvn`. Num multi-módulo, roda `compile -Dmaven.main.skip=true` junto: assim um módulo que depende de outro do mesmo reactor resolve sem `mvn install`. O compilador Java é pulado, mas plugins presos às fases até `compile` (geração de código, Kotlin, enforcer, frontend) rodam, e o `verify` demora o que eles demoram. O resultado é o grafo **efetivo**, depois da mediação de versões (nearest-wins) e do `dependencyManagement`.

**Quem puxa o pacote:**
```bash
./mvnw -B dependency:tree -Dincludes=<groupId>:<artifactId>
```
Num submódulo, use `-pl <modulo> -am`.

**Onde fica a versão.** Procure nesta ordem:
1. `<properties>` (`<jackson.version>`): troque a property;
2. `<dependencyManagement>` do próprio POM ou do POM pai do projeto;
3. **parent externo ou BOM importado** (`spring-boot-starter-parent`, `<scope>import</scope>`): o ideal é subir o parent/BOM para um patch que já traga a versão corrigida. Se não houver, sobrescreva a **property que o BOM usa**. No Spring Boot, por exemplo, `<jackson-bom.version>` e `<log4j2.version>`; veja a lista de properties da versão usada;
4. versão literal na `<dependency>`.

**Direto:** suba a versão no lugar onde ela é definida (lista acima). Não duplique a versão em outro lugar.

**Transitivo:**
1. Suba a dependência direta que traz o pacote, se houver patch que já resolva.
2. Senão, fixe no `<dependencyManagement>` do POM raiz (exemplo testado com `log4j-core`):
   ```xml
   <dependencyManagement>
     <dependencies>
       <!-- pin de segurança: GHSA-xxxx; remover quando <pai> trouxer >= 2.17.1 -->
       <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.17.1</version></dependency>
     </dependencies>
   </dependencyManagement>
   ```
   Num multi-módulo, coloque no POM pai/agregador.

**Qualificadores de versão:**
- `.RELEASE`, `.Final` e `.GA` equivalem à versão pura.
- `-jre` e `-android` (Guava) são variantes: mantenha a mesma variante que o projeto já usa.

**Build/teste:** `./mvnw -B verify` (ou `mvn -B verify`). Use o JDK do projeto (`maven.compiler.release`/`toolchains.xml`).

**Feeds:** se o `settings.xml` exigir credenciais (Nexus/Artifactory) e a resolução falhar com 401, pare e pergunte.

---

## Java: Gradle

Fonte do `verify`:
- se existirem `gradle.lockfile`s (dependency locking), lê os lockfiles;
- senão, roda uma tarefa temporária (init script gerado em `.git/security-fix/`) que imprime o que cada configuração resolvível de cada subprojeto resolve. Usa `./gradlew` se existir.

**Quem puxa o pacote:**
```bash
./gradlew dependencyInsight --dependency <artifactId> --configuration runtimeClasspath
./gradlew :<subprojeto>:dependencyInsight --dependency <artifactId> --configuration runtimeClasspath
```

**Onde fica a versão.** Procure nesta ordem:
1. `gradle/libs.versions.toml` (version catalog): seções `[versions]` e `[libraries]`;
2. `build.gradle(.kts)` do subprojeto, ou um `buildSrc`/convention plugin;
3. **plataforma/BOM:** `implementation(platform("..."))` ou o plugin `io.spring.dependency-management`. Neste último, sobrescreva com `ext['log4j2.version'] = '2.17.1'`.

**Direto:** suba a versão onde ela é definida (lista acima).

**Transitivo:**
1. Suba a dependência direta que traz o pacote. Exemplo testado: `log4j-slf4j-impl` 2.14.1 → 2.17.1 corrige o `log4j-core`.
2. Senão, use `constraints`:
   ```kotlin
   dependencies {
       constraints {
           implementation("org.apache.logging.log4j:log4j-core:2.17.1") { because("GHSA-xxxx") }
       }
   }
   ```

**Dependency locking:**
- Se houver `gradle.lockfile`, regenere: `./gradlew dependencies --write-locks`. Em multi-projeto, rode em cada subprojeto ou use a tarefa que o projeto já tiver.
- Commite os lockfiles.

**Build/teste:** `./gradlew build`.

**JDK:**
- O Gradle roda com `JAVA_HOME` ou com o `java` do PATH.
- Se o projeto usa toolchain (`java { toolchain { languageVersion = ... } }`), esse JDK precisa estar instalado ou com auto-provisioning ligado.
- Se o `toolchain` avisar que `java` e `javac` são de versões diferentes, exporte `JAVA_HOME` para o JDK completo.

**Configuration cache:** a tarefa de listagem roda com `--no-configuration-cache`, o que não afeta o projeto.

---

## npm (`package-lock.json`)

**Quem puxa o pacote** (não precisa de `node_modules`):
```bash
npm ls <pkg> --all --package-lock-only
```
Se o pacote estiver em `dependencies`/`devDependencies` do `package.json`, é direto.

**Direto:**
```bash
npm install <pkg>@^<target> --package-lock-only --ignore-scripts        # dependencies
npm install -D <pkg>@^<target> --package-lock-only --ignore-scripts     # devDependencies
```

**Transitivo:**
1. `npm update <pkg> --package-lock-only --ignore-scripts`. Resolve quando a faixa do pai já aceita a versão corrigida.
2. Se não resolver, suba o pai. Use `npm view <pai> versions --json` e `npm view <pai>@<v> dependencies` para achar a primeira versão que aceita `>= target`, e então `npm install <pai>@^<v> --package-lock-only --ignore-scripts`.
3. Último recurso: `overrides` no `package.json`, de preferência com escopo:
   ```json
   "overrides": { "<pkg>@<faixa vulnerável>": "^<target>" }
   ```
   Só use override se a `target` tiver o **mesmo major** que o pai espera. Senão, é quebra garantida. Rode `npm install --package-lock-only --ignore-scripts` depois.

**Armadilhas:**
- Subir um pai pode trazer **outras** dependências vulneráveis. O `grype-diff` mostra isso. Exemplo real: `@actions/github` 5 → 6 corrige o `@octokit/*`, mas traz `undici` 5.x com várias GHSAs.
- Pacotes `@octokit/*` recentes e `@actions/github` ≥ 9 são **ESM-only** (`"type": "module"`). Se o projeto é CommonJS (`require(...)`), isso é decisão do usuário: pare e pergunte.
- **GitHub Action em JS:** se `action.yml` aponta para `dist/index.js` versionado, rode o build (`npm run build`, `npm run package` ou `ncc build`) e commite o `dist/`.
- Para os testes, sincronize o `node_modules` com `npm ci` depois da atualização.

## yarn (`yarn.lock`)

- **Quem puxa:** `yarn why <pkg>`.
- **Yarn 1 (classic):**
  - direto: `yarn upgrade <pkg>@^<target>`;
  - transitivo: `"resolutions": { "<pkg>": "^<target>" }` no `package.json` e depois `yarn install`.
- **Yarn 2+ (berry):**
  - direto: `yarn up <pkg>@^<target>`;
  - transitivo: `yarn up -R <pkg>` ou `resolutions`.

## pnpm (`pnpm-lock.yaml`)

- **Quem puxa:** `pnpm why <pkg>`.
- **Direto:** `pnpm update <pkg>@^<target>`.
- **Transitivo:** `pnpm update <pkg> --depth Infinity`. Se não bastar, use overrides:
  - pnpm ≤ 9: `"pnpm": { "overrides": { "<pkg>": "^<target>" } }` no `package.json`;
  - pnpm 10+: `overrides:` no `pnpm-workspace.yaml`.

  Rode `pnpm install` depois.

---

## Python: Poetry (`poetry.lock`)

- **Quem puxa:** `poetry show --tree` ou `poetry show <pkg>`. Se estiver em `[project.dependencies]` ou `[tool.poetry.dependencies]`, é direto.
- **Tente primeiro:** `poetry update --lock <pkg>`. Só atualiza o lock, sem instalar.
- **Se a restrição bloquear:**
  - direto: `poetry add "<pkg>>=<target>" --lock` e ajuste o limite superior se for preciso;
  - transitivo: suba o pai com `poetry add "<pai>@^<v>" --lock`. Em último caso, declare o pacote como dependência explícita com `>=<target>` e anote no PR.
- **Ambiente para testes:** `poetry install` e depois `poetry run pytest`.

## Python: uv (`uv.lock`)

- `uv lock --upgrade-package <pkg>`
- Se a restrição bloquear: `uv add "<pkg>>=<target>"`. Para transitivo em último caso, use `[tool.uv] constraint-dependencies = ["<pkg>>=<target>"]`.
- **Testes:** `uv sync` e depois `uv run pytest`.

## Python: pip-tools (`requirements.in` → `requirements.txt`)

```bash
pip-compile --upgrade-package "<pkg>==<target>" requirements.in
```

## Python: `requirements.txt` com pins

- Troque o pin para `<pkg>==<target>`.
- Valide num venv descartável:
  ```bash
  python -m venv /tmp/v
  /tmp/v/bin/pip install -r requirements.txt
  /tmp/v/bin/pip check
  ```
- Requirement sem versão exata (`pkg>=1`) aparece como `UNKNOWN` no `verify`: a versão real depende do install.

## Python: Pipenv (`Pipfile.lock`)

- `pipenv update <pkg>`
- Se a restrição bloquear: `pipenv install "<pkg>>=<target>"`.

---

## Go (`go.mod`)

As versões do GitHub vêm sem `v`. No Go, use `v<target>`.

```bash
go mod why -m <modulo>          # quem puxa
go get <modulo>@v<target>
go mod tidy
go build ./... && go vet ./... && go test ./...
```

- Se existir a pasta `vendor/`, rode `go mod vendor` e commite.
- Em workspaces com `go.work`, rode dentro do módulo certo.
- Se o alerta for da **stdlib/toolchain** (pacote `stdlib` ou `golang.org/toolchain`), a correção é subir `go`/`toolchain` no `go.mod` e a versão do Go no CI. Isso muda o runtime: pergunte ao usuário.
- **Opcional:** `govulncheck ./...` mostra se o código chega a chamar a função vulnerável. Isso é bom contexto para o PR.

## Rust (`Cargo.lock`)

- `cargo tree -i <crate>` mostra quem puxa.
- `cargo update -p <crate> --precise <target>`
- Se o `Cargo.toml` bloquear, ajuste a versão do requisito e rode `cargo update -p <crate>`.

## Ruby (`Gemfile.lock`)

- `bundle update <gem> --conservative`
- Se o `Gemfile` bloquear, ajuste a restrição e repita o comando.

## PHP (`composer.lock`)

- **Direto:** `composer require <vendor/pkg>:^<target> --no-scripts`.
- **Transitivo:** `composer update <vendor/pkg> --with-dependencies --no-scripts`.

## GitHub Actions (`ecosystem: actions`)

- Troque `uses: owner/action@<ref>` em `.github/workflows/*.yml` para a versão corrigida. Se o repositório fixa por SHA, use o SHA da tag corrigida: `gh api repos/<owner>/<action>/git/ref/tags/<tag>`.
- O `verify` devolve `UNKNOWN` e o grype não analisa workflows. A prova é o diff e a versão citada no advisory.
