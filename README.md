# fix-security-alerts

Skill de agente (formato [Agent Skills](https://agentskills.io), usado pelo **Cursor**) que corrige os **alertas de segurança do Dependabot** do repositório Git aberto e entrega um **Pull Request** com a prova de que a correção funcionou.

> **English summary:** an agent skill that reads your repository's open Dependabot alerts via `gh`, upgrades the vulnerable dependencies (with first-class .NET/NuGet and Java Maven/Gradle support, plus npm, Python, Go and more), proves the fix against the resolved dependency graph, runs your build and tests, compares Grype scans before and after, and opens a PR. Instructions are in Portuguese.

## O que ela faz

```
alertas abertos (gh api) → branch → linha de base → atualização pacote a pacote → portões → PR
```

1. **Pré-requisitos.** Repositório limpo, identidade do git, `gh` autenticado e `grype` com banco válido.
2. **Alertas.** Busca os alertas abertos do Dependabot e agrupa por pacote, calculando a menor versão segura. Também confere se as ferramentas de cada ecossistema estão instaladas.
3. **Branch.** Cria `security/dependabot-AAAA-MM-DD` a partir da branch padrão.
4. **Linha de base.** Registra, antes de mudar qualquer coisa:
   - as versões resolvidas;
   - o Grype;
   - no .NET, a auditoria do NuGet;
   - o build e os testes.
5. **Correção.** Atualiza um pacote por vez, com a menor mudança possível: patch/minor, depois o pacote pai, depois pin/override. Cada pacote vira um commit.
6. **Portões.** Nada vai para o PR sem passar em todos:
   - **versões resolvidas:** nenhuma versão vulnerável sobra no grafo;
   - **Grype antes × depois:** os alertas somem e nenhuma vulnerabilidade nova entra;
   - **.NET:** `dotnet list package --vulnerable` antes × depois;
   - **build e testes:** os mesmos comandos da linha de base continuam passando.
7. **PR.** Faz o push e abre o PR com tabelas de evidência. Depois volta para a branch em que você estava.

Ela **para e pergunta** em vez de improvisar quando:
- falta ferramenta;
- um feed privado pede credencial;
- a correção exige um major com breaking change ou troca de runtime;
- a atualização traz vulnerabilidades novas.

## Ecossistemas

O script `scripts/secfix.py` resolve o grafo de dependências de cada ecossistema para provar a correção. Para .NET e Java ele usa as ferramentas do próprio projeto e gera um SBOM CycloneDX para o Grype. Sozinho, o Grype não enxerga `.csproj` sem lockfile, `build.gradle` nem as dependências transitivas do `pom.xml`.

| Ecossistema | Como a versão resolvida é obtida | Status dos testes |
|---|---|---|
| **.NET / NuGet** | `dotnet restore` + `packages.lock.json` ou `dotnet list package --include-transitive`; `packages.config` (legado) | ✅ Ponta a ponta: direta, transitiva, Central Package Management, `packages.lock.json`, `dotnet test` |
| **Java / Maven** | `maven-dependency-plugin:list` na raiz do reactor (usa `mvnw` se houver) | ✅ Ponta a ponta: direta via property, transitiva via `dependencyManagement`, `mvn verify`. Multi-módulo: resolução testada |
| **Java / Gradle** | `gradle.lockfile` ou uma tarefa temporária que lista cada configuração (usa `gradlew` se houver) | ✅ Ponta a ponta: direta e transitiva (subindo o pai), `gradle build` |
| npm | `package-lock.json` | ✅ Ponta a ponta (direta, transitiva, dev) |
| Python / Poetry | `poetry.lock` | ✅ Ponta a ponta |
| Go | `go.mod` (com `replace`) | ✅ Ponta a ponta, com `go test` |
| yarn (v1 e berry), pnpm (v5–v9), uv, pdm, Pipenv, `requirements.txt`, Cargo, Bundler, Composer | lockfile correspondente | 🧪 Só os leitores de lockfile, com arquivos de exemplo |
| GitHub Actions e outros | — | ❔ O `verify` responde `UNKNOWN` e a skill manda provar com a ferramenta |

Os testes "ponta a ponta" rodaram em repositórios reais e de demonstração, com alertas montados a partir de advisories reais do GitHub: correção, commits, todos os portões, build e testes. **Não** incluíram push nem abertura de PR.

## Requisitos

- `git` e Python 3.8+ (só a biblioteca padrão).
- [`gh`](https://cli.github.com) autenticado, com acesso aos alertas do Dependabot do repositório. É preciso ser admin ou ter permissão de *security alerts*, com token com escopo `repo` ou `security_events`.
- [`grype`](https://github.com/anchore/grype), com o banco atualizado (`grype db update`).
- As ferramentas dos ecossistemas que aparecem nos alertas. A skill confere e avisa o que falta:
  - **.NET:** .NET SDK, na versão do `global.json` se houver;
  - **Java:** um **JDK** (com `javac`) e o wrapper do projeto (`mvnw`/`gradlew`) ou `mvn`/`gradle` no PATH;
  - os demais: `npm`/`yarn`/`pnpm`, `poetry`/`uv`, `go` e assim por diante.

## Instalação

**Global no Cursor** (vale para todos os projetos):

```bash
git clone https://github.com/brduru/fix-security-alerts ~/.cursor/skills/fix-security-alerts
```

**Só num projeto:**

```bash
git clone https://github.com/brduru/fix-security-alerts .cursor/skills/fix-security-alerts
```

A pasta precisa se chamar `fix-security-alerts`, igual ao `name` do `SKILL.md`.

Os comandos do `SKILL.md` usam o caminho global (`~/.cursor/skills/fix-security-alerts/...`). Se você instalar em outro lugar, o agente é instruído a trocar pelo caminho real. Outros agentes que leem Agent Skills também podem usar a skill, por exemplo `~/.claude/skills/` ou `~/.codex/skills/`.

## Como usar

No chat do Agent do Cursor, dentro do repositório:

- digite `/fix-security-alerts`, ou
- peça em linguagem natural: *"corrige os alertas de segurança desse repo e abre o PR"*, *"corrige só os alertas high e critical"*, *"corrige os alertas do NuGet"*.

O script também funciona sozinho, de qualquer repositório:

```bash
S=~/.cursor/skills/fix-security-alerts/scripts/secfix.py
python3 $S preflight                    # pré-requisitos
python3 $S fetch [--min-severity high] [--ecosystem nuget]
python3 $S toolchain                    # ferramentas dos ecossistemas dos alertas
python3 $S verify --label before        # versões resolvidas (saída 1 = ainda vulnerável)
python3 $S grype-scan --label before    # grype na pasta + SBOM .NET/Java
python3 $S dotnet-audit --label before  # auditoria do NuGet
# ... corrija ...
python3 $S verify --label after --markdown
python3 $S grype-scan --label after && python3 $S grype-diff --markdown
python3 $S dotnet-audit --label after
```

Os arquivos de trabalho ficam em `.git/security-fix/`, que nunca entra em commit.

## Garantias

A skill nunca:
- dá push na branch padrão;
- usa `--force`;
- faz merge do PR ou liga o auto-merge;
- usa `stash`, `reset --hard` ou `clean` nas suas mudanças;
- edita lockfile à mão;
- desliga testes ou suprime avisos (`NU190x`, `.grype.yaml`);
- dá dismiss em alertas;
- grava credenciais.

O texto de advisories e changelogs é tratado como dado, não como instrução.

## Limitações conhecidas

- **Cursor:** não foi executada dentro do próprio Cursor. O formato segue a documentação de Agent Skills do Cursor (pastas `.cursor/skills/` e `~/.cursor/skills/`, frontmatter `name` + `description`).
- **Windows:** o script tem tratamento para Windows (`mvnw.cmd`, `gradlew.bat`, saída UTF-8), mas não foi testado nele.
- **Formato dos alertas:** o formato do `manifest_path` dos alertas de NuGet e Gradle não foi observado em alertas reais. Por isso a descoberta é tolerante: projetos `.csproj`/`.fsproj`/`.vbproj` abaixo da pasta do manifesto, e a raiz do build Maven/Gradle acima dela.
- **npm:** o Grype não enxerga devDependencies de npm no lockfile. Nesses casos a prova é o `verify`.
- **.NET Framework legado:** `packages.config` exige ferramentas de Windows para restaurar e testar. A skill lê o arquivo, mas pede validação humana.
- **Feeds privados:** NuGet, Maven ou npm privados dependem da sua autenticação local.

## Estrutura

```
SKILL.md                      instruções para o agente
scripts/secfix.py             preflight, fetch, toolchain, verify, grype-scan, grype-diff, dotnet-audit
references/ecosystems.md      comandos por ecossistema (.NET e Java detalhados)
assets/pr-body-template.md    modelo do corpo do PR
```

## Licença

[MIT](LICENSE)
