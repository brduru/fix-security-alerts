#!/usr/bin/env python3
"""Gera as versoes da skill para cada agente a partir de src/.

    python3 tools/build.py          # regera cursor/, claude/ e copilot/
    python3 tools/build.py --check  # falha se as pastas geradas estiverem desatualizadas

Edite sempre src/; nunca as pastas geradas.
"""
import filecmp
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "fix-security-alerts"
VERSION = "1.1.0"

COMO_CHAMAR_PATH = (
    "**Como chamar o script:** os comandos abaixo usam o caminho `{secfix}`, que aponta para "
    "`scripts/secfix.py` dentro da pasta deste SKILL.md. Se a skill foi copiada para outro lugar sem o "
    "`install.py` (por exemplo, `{project}` dentro do projeto), troque pelo caminho da pasta onde está "
    "este SKILL.md. Escreva o comando completo toda vez; não guarde o comando numa variável de shell. "
    "No Windows, use `py` ou `python` no lugar de `python3`."
)

VARIANTS = {
    "cursor": {
        "dir": os.path.join("cursor", NAME),
        "secfix": f"~/.cursor/skills/{NAME}/scripts/secfix.py",
        "como": COMO_CHAMAR_PATH.replace("{project}", f".cursor/skills/{NAME}/"),
    },
    "copilot": {
        "dir": os.path.join("copilot", NAME),
        "secfix": f"~/.copilot/skills/{NAME}/scripts/secfix.py",
        "como": COMO_CHAMAR_PATH.replace("{project}", f".github/skills/{NAME}/"),
    },
    "claude": {
        "dir": os.path.join("claude", "skills", NAME),
        # o Claude Code substitui ${CLAUDE_SKILL_DIR} pela pasta da skill (pessoal, projeto ou plugin)
        "secfix": '"${CLAUDE_SKILL_DIR}/scripts/secfix.py"',
        "como": (
            "**Como chamar o script:** os comandos abaixo já trazem o caminho de `scripts/secfix.py` "
            "dentro da pasta desta skill. Use-os como estão. Se o shell disser que o arquivo não existe, use o "
            "caminho absoluto de `scripts/secfix.py` na pasta desta skill (a \"base directory\" mostrada ao "
            "carregar a skill). Escreva o comando completo toda vez; não "
            "guarde o comando numa variável de shell. No Windows, use `py` ou `python` no lugar de `python3`."
        ),
    },
}

PLUGIN_JSON = {
    "name": NAME,
    "description": "Corrige os alertas do Dependabot: atualiza dependências (.NET, Java Maven/Gradle, npm, "
                   "Python, Go...), prova a correção, roda build, testes e Grype, e abre o PR.",
    "version": VERSION,
    "author": {"name": "Bruno Durú"},
    "homepage": f"https://github.com/brduru/{NAME}",
    "license": "MIT",
}

MARKETPLACE_JSON = {
    "name": NAME,
    "description": "Skill que corrige alertas de segurança do Dependabot e abre o PR.",
    "owner": {"name": "Bruno Durú"},
    "plugins": [{"name": NAME, "source": "./claude", "description": PLUGIN_JSON["description"],
                 "version": VERSION}],
}


def render(variant, out_root):
    v = VARIANTS[variant]
    dest = os.path.join(out_root, v["dir"])
    src = os.path.join(ROOT, "src")
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    skill = os.path.join(dest, "SKILL.md")
    with open(skill, encoding="utf-8") as f:
        text = f.read()
    secfix = v["secfix"]
    text = text.replace("{{COMO_CHAMAR}}", v["como"].replace("{secfix}", secfix)).replace("{{SECFIX}}", secfix)
    assert "{{SECFIX}}" not in text and "{{COMO_CHAMAR}}" not in text
    with open(skill, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    shutil.copy(os.path.join(ROOT, "LICENSE"), os.path.join(dest, "LICENSE"))
    if variant == "claude":
        meta = os.path.join(out_root, "claude", ".claude-plugin")
        os.makedirs(meta)
        _dump(os.path.join(meta, "plugin.json"), PLUGIN_JSON)


def _dump(path, data):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")


def build(out_root):
    for variant in VARIANTS:
        render(variant, out_root)
    os.makedirs(os.path.join(out_root, ".claude-plugin"))
    _dump(os.path.join(out_root, ".claude-plugin", "marketplace.json"), MARKETPLACE_JSON)


GENERATED = ["cursor", "copilot", "claude", ".claude-plugin"]


def same_tree(a, b):
    cmp = filecmp.dircmp(a, b, ignore=["__pycache__"])
    if cmp.left_only or cmp.right_only or cmp.funny_files:
        return False
    _, mismatch, errors = filecmp.cmpfiles(a, b, cmp.common_files, shallow=False)
    return not mismatch and not errors and all(same_tree(os.path.join(a, d), os.path.join(b, d)) for d in cmp.common_dirs)


def main():
    check = "--check" in sys.argv[1:]
    with tempfile.TemporaryDirectory() as tmp:
        build(tmp)
        if check:
            stale = [g for g in GENERATED if not os.path.isdir(os.path.join(ROOT, g))
                     or not same_tree(os.path.join(tmp, g), os.path.join(ROOT, g))]
            if stale:
                print("Desatualizado: " + ", ".join(stale) + ". Rode `python3 tools/build.py` e commite.")
                return 1
            print("OK: cursor/, copilot/ e claude/ batem com src/.")
            return 0
        for g in GENERATED:
            target = os.path.join(ROOT, g)
            if os.path.isdir(target):
                shutil.rmtree(target)
            shutil.copytree(os.path.join(tmp, g), target)
    print("Gerado: " + ", ".join(g + "/" for g in GENERATED))
    return 0


if __name__ == "__main__":
    sys.exit(main())
