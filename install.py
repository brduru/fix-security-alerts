#!/usr/bin/env python3
"""Instala a skill fix-security-alerts para Cursor, Claude Code ou GitHub Copilot.

    python3 install.py cursor                  # ~/.cursor/skills/fix-security-alerts
    python3 install.py claude                  # ~/.claude/skills/fix-security-alerts
    python3 install.py copilot                 # ~/.copilot/skills/fix-security-alerts
    python3 install.py copilot --project .     # <repo>/.github/skills/fix-security-alerts
    python3 install.py all                     # os tres, na pasta pessoal

--project DIR instala dentro de um repositorio (para versionar e compartilhar com o time):
Cursor em .cursor/skills/, Claude Code em .claude/skills/, Copilot em .github/skills/.
--force substitui uma instalacao anterior desta skill.
"""
import argparse
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "fix-security-alerts"

AGENTS = {
    #          pasta gerada no repo                     pessoal                       projeto                 caminho padrao no SKILL.md
    "cursor": (os.path.join("cursor", NAME), os.path.join("~", ".cursor", "skills"), os.path.join(".cursor", "skills"),
               f"~/.cursor/skills/{NAME}/scripts/secfix.py"),
    "claude": (os.path.join("claude", "skills", NAME), os.path.join("~", ".claude", "skills"),
               os.path.join(".claude", "skills"), None),  # o Claude Code resolve ${CLAUDE_SKILL_DIR}
    "copilot": (os.path.join("copilot", NAME), os.path.join("~", ".copilot", "skills"),
                os.path.join(".github", "skills"), f"~/.copilot/skills/{NAME}/scripts/secfix.py"),
}


def install(agent, project, force):
    src_rel, personal, proj_dir, default_path = AGENTS[agent]
    src = os.path.join(HERE, src_rel)
    if not os.path.isfile(os.path.join(src, "SKILL.md")):
        sys.exit(f"nao achei {src_rel}/SKILL.md: rode a partir de um clone completo do repositorio.")
    if project:
        project = os.path.abspath(project)
        if not os.path.isdir(project):
            sys.exit(f"--project: {project} nao existe.")
        dest = os.path.join(project, proj_dir, NAME)
    else:
        dest = os.path.join(os.path.expanduser(personal), NAME)

    if os.path.exists(dest):
        old = os.path.join(dest, "SKILL.md")
        ours = os.path.isfile(old) and f"name: {NAME}" in open(old, encoding="utf-8", errors="replace").read()
        if not force:
            sys.exit(f"{dest} ja existe. Use --force para substituir.")
        if not ours:
            sys.exit(f"{dest} existe e nao parece ser esta skill; nao vou apagar. Remova a mao se for o caso.")
        shutil.rmtree(dest)

    shutil.copytree(src, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

    if default_path:
        # Cursor e Copilot nao tem variavel para a pasta da skill: grava o caminho real.
        # No projeto, caminho relativo a raiz do repositorio (o SKILL.md manda rodar tudo la),
        # para nao versionar um caminho da sua maquina.
        if project:
            real = "/".join([*proj_dir.split(os.sep), NAME, "scripts", "secfix.py"])
        else:
            real = os.path.join(dest, "scripts", "secfix.py")
            real = f'"{real}"' if (" " in real or os.name == "nt") else real
        skill = os.path.join(dest, "SKILL.md")
        with open(skill, encoding="utf-8") as f:
            text = f.read()
        with open(skill, "w", encoding="utf-8", newline="\n") as f:
            f.write(text.replace(default_path, real))

    print(f"✅ {agent}: instalada em {dest}")
    return dest


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("agent", choices=[*AGENTS, "all"])
    p.add_argument("--project", metavar="DIR", help="instala dentro deste repositorio em vez da pasta pessoal")
    p.add_argument("--force", action="store_true", help="substitui uma instalacao anterior desta skill")
    a = p.parse_args()
    for agent in (AGENTS if a.agent == "all" else [a.agent]):
        install(agent, a.project, a.force)
    print("\nNo chat do agente, dentro do repositorio: /fix-security-alerts "
          "(ou peca: \"corrige os alertas de seguranca e abre o PR\").")
    if a.agent in ("copilot", "all"):
        print("Copilot: no VS Code, precisa da versao 1.108 ou mais nova, em modo agente.")


if __name__ == "__main__":
    main()
