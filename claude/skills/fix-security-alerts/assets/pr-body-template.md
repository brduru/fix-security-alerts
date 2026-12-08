<!--
Modelo do corpo do PR. Substitua os blocos {{...}}, apague as seções e linhas que não se aplicam
e todos os comentários <!-- --> (este inclusive). Deixe uma linha em branco entre os blocos colados.
Idioma: o do histórico de commits do repositório. Se for inglês, traduza tudo (títulos inclusive).
As saídas do secfix.py entram como estão: `verify --markdown` gera a tabela de pacotes, e
`grype-diff --markdown` gera o resumo, a tabela de alvos e a de novas vulnerabilidades.
Não copie texto de advisories além do resumo curto.
-->
## 🔒 Correção de alertas de segurança de dependências

Este PR corrige **{{N_ALERTAS}} alerta(s) do Dependabot** em **{{N_PACOTES}} pacote(s)**.
<!-- Só se o fetch mostrou PRs do Dependabot para estes pacotes; senão apague a linha abaixo. -->
Substitui {{#N, #M}} (PRs do Dependabot).

### Pacotes atualizados

{{SAIDA: secfix.py verify --label after --markdown}}

### Como foi verificado

**1. Lockfile.** As versões resolvidas ficaram fora das faixas vulneráveis (`secfix.py verify`): {{OK / detalhes}}

**2. Build e testes.** Os comandos são os mesmos da linha de base:

| Comando | Antes | Depois |
|---|---|---|
| `{{comando}}` | {{✅ ou ❌}} | {{✅ ou ❌}} |

**3. Grype**

{{SAIDA COMPLETA: secfix.py grype-diff --markdown — já inclui o resumo e as tabelas}}

{{SE_HOUVER_NOT_DETECTED: "O grype não enxerga alguns desses pacotes (por exemplo, devDependencies de npm no lockfile). Para eles, a prova é a checagem do lockfile acima."}}

<!-- só .NET: -->
**4. Auditoria do NuGet** (`dotnet list package --vulnerable --include-transitive`): {{N antes}} → {{N depois}} vulnerabilidade(s) distinta(s); alvos: {{RESOLVED / ...}}. Avisos NU1901–NU1904 no restore: {{antes}} → {{depois}}.

### Não corrigidos neste PR

| Pacote | Alerta | Motivo |
|---|---|---|
| `{{pkg}}` | {{#N GHSA-...}} | {{sem versão corrigida / quebra testes / exige major com mudança de código}} |

### Pontos para revisão

- {{bumps major, overrides/resolutions, código ajustado, dist/ regenerado, mudança de runtime}}

---

Os alertas do Dependabot são fechados automaticamente quando este PR entra em `{{default_branch}}`.
