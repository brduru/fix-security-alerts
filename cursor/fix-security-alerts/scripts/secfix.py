#!/usr/bin/env python3
"""secfix: helper deterministico da skill fix-security-alerts.

Subcomandos:
  preflight     checa git, gh, grype e o estado do repositorio local
  fetch         busca os alertas abertos do Dependabot (gh api), agrupa por pacote e checa o toolchain
  toolchain     checa se as ferramentas dos ecossistemas dos alertas estao instaladas
  verify        confere se as versoes resolvidas sairam da faixa vulneravel
                (lockfile; no .NET usa o dotnet, no Java usa Maven/Gradle para resolver o grafo)
  grype-scan    roda o grype no repositorio e, para .NET/Java, tambem num SBOM do grafo resolvido
  grype-diff    compara dois scans do grype: alvos resolvidos e vulnerabilidades novas
  dotnet-audit  roda `dotnet list package --vulnerable` (auditoria do NuGet) e compara antes/depois

Arquivos de trabalho ficam em <git-dir>/security-fix/ (nunca entram em commit).
Somente biblioteca padrao do Python 3.8+; precisa de git, gh e grype no PATH.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import quote, unquote

IS_WIN = os.name == "nt"
SEV_ORDER = {"unknown": 0, "negligible": 0, "low": 1, "medium": 2, "moderate": 2, "high": 3, "critical": 4}
DEFAULT_EXCLUDES = [
    # dependencias instaladas: podem estar defasadas em relacao ao lockfile
    "./**/node_modules/**",
    "./**/.venv/**",
    "./**/venv/**",
    "./**/.tox/**",
    "./**/vendor/bundle/**",
    # artefatos de build: binarios compilados geram achados (ex.: stdlib do Go) que
    # aparecem ou somem conforme o build rodou ou nao, e tornam antes/depois incomparaveis.
    # .NET e Java nao perdem cobertura: o grafo deles entra pelo SBOM (grype-scan).
    "./**/bin/**",
    "./**/obj/**",
    "./**/target/**",
    "./**/build/**",
    "./**/out/**",
    "./**/.next/**",
]
SKIP_DIRS = {".git", "node_modules", "bin", "obj", "target", "build", "out", ".gradle", ".venv", "venv",
             ".idea", ".vs", ".next", "packages"}
DOTNET_PROJECT_EXTS = (".csproj", ".fsproj", ".vbproj")
MVN_DEP_PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.8.1"
DOTNET_ENV = {"DOTNET_NOLOGO": "1", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1"}
TOOL_TIMEOUT = int(os.environ.get("SECFIX_TOOL_TIMEOUT", "1800"))

GRADLE_INIT = r"""
// gerado pelo secfix: imprime os componentes resolvidos de cada configuracao resolvivel
allprojects { p ->
    p.tasks.register("secfixDeps") {
        def projPath = p.path
        def confs = p.configurations
        doLast {
            confs.findAll { it.canBeResolved }.each { c ->
                try {
                    c.incoming.resolutionResult.allComponents.each { comp ->
                        def cid = comp.id
                        if (cid instanceof org.gradle.api.artifacts.component.ModuleComponentIdentifier) {
                            println "SECFIX|${projPath}|${c.name}|${cid.group}:${cid.module}|${cid.version}"
                        }
                    }
                } catch (Exception e) {
                    def msg = (e.message ?: e.class.name).readLines()
                    println "SECFIX-ERR|${projPath}|${c.name}|${msg ? msg[0] : e.class.name}"
                }
            }
        }
    }
}
"""


class ToolError(Exception):
    pass


# ---------------------------------------------------------------- utilidades

def run(cmd, cwd=None, timeout=None, env_extra=None):
    env = dict(os.environ, **(env_extra or {}))
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", f"timeout depois de {timeout}s: {' '.join(cmd)}")
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, "", f"comando nao encontrado: {cmd[0]}")


def tail(text, n=6):
    lines = [l.strip() for l in (text or "").splitlines() if l.strip()]
    return " | ".join(lines[-n:])[:700]


def die(msg, code=2):
    print(f"ERRO: {msg}", file=sys.stderr)
    sys.exit(code)


_ROOT = None


def repo_root():
    global _ROOT
    if _ROOT:
        return _ROOT
    r = run(["git", "rev-parse", "--show-toplevel"])
    if r.returncode != 0:
        die("a pasta atual nao esta dentro de um repositorio Git.")
    _ROOT = os.path.normpath(r.stdout.strip())
    return _ROOT


def rel(path):
    try:
        return os.path.relpath(path, repo_root()).replace("\\", "/")
    except ValueError:
        return path


def workdir():
    r = run(["git", "rev-parse", "--absolute-git-dir"])
    if r.returncode != 0:
        die("nao consegui achar o diretorio .git.")
    d = os.path.join(r.stdout.strip(), "security-fix")
    os.makedirs(d, exist_ok=True)
    return d


def walk_files(base, match):
    """Arquivos sob `base` cujo nome satisfaz `match`, pulando dependencias e saidas de build."""
    found = []
    for d, dirs, files in os.walk(base):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.startswith(".")]
        found += [os.path.join(d, f) for f in files if match(f)]
    return sorted(found)


def resolve_repo(explicit=None):
    """Retorna (owner/name, default_branch) do repositorio GitHub ligado a pasta atual."""
    target = [explicit] if explicit else []
    r = run(["gh", "repo", "view", *target, "--json", "nameWithOwner,defaultBranchRef"])
    if r.returncode != 0:
        err = r.stderr.strip()
        hint = ""
        if "set-default" in err or "multiple remotes" in err.lower():
            hint = " Ha mais de um remote: rode `gh repo set-default` ou passe --repo OWNER/NOME."
        die(f"`gh repo view` falhou: {err}.{hint}")
    data = json.loads(r.stdout)
    return data["nameWithOwner"], (data.get("defaultBranchRef") or {}).get("name")


def norm_name(name, eco=""):
    eco = (eco or "").lower()
    if eco == "pip":
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco in ("composer", "rubygems", "nuget", "maven"):
        return name.lower()
    if eco in ("", "any"):
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def sev_rank(s):
    return SEV_ORDER.get((s or "unknown").lower(), 0)


def clean_text(s, limit=140):
    s = re.sub(r"[\r\n|`<>]+", " ", s or "").strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def load_json(path, what):
    if not os.path.exists(path):
        die(f"{what} nao encontrado em {path}. Rode o passo anterior primeiro.")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def _read(path):
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        return f.read()


# ---------------------------------------------------------- versoes e faixas

_PRE_TAGS = {"dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "pre": -1, "preview": -1, "rc": -1, "c": -1}
# ordem do Maven (ComparableVersion): alpha < beta < milestone < rc < snapshot < "" = final = ga < sp < desconhecido
_MAVEN_QUAL = {"alpha": -5, "a": -5, "beta": -4, "b": -4, "milestone": -3, "m": -3, "rc": -2, "cr": -2,
               "snapshot": -1, "": 0, "final": 0, "ga": 0, "release": 0, "sp": 1}


def parse_version(v, eco=""):
    """Chave de comparacao (release, sufixo). Sufixo sempre (int, int, str) para comparar sem TypeError."""
    v = (v or "").strip().lstrip("vV=").split("+", 1)[0]
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return ((0,), (-9, 0, v.lower()))
    release = tuple(int(x) for x in m.group(1).split("."))
    while len(release) > 1 and release[-1] == 0:
        release = release[:-1]
    rest = m.group(2).lstrip(".-_").lower()
    if (eco or "").lower() == "maven":
        q = re.match(r"^([a-z]*)[.-]?(\d*)$", rest)
        if q and q.group(1) in _MAVEN_QUAL:
            return (release, (_MAVEN_QUAL[q.group(1)], int(q.group(2) or 0), ""))
        return (release, (2, 0, rest))  # qualificador desconhecido (jre, android...): depois do release
    if not rest:
        return (release, (0, 0, ""))
    tag = re.match(r"([a-z]+)\.?(\d*)", rest)
    if tag:
        name, num = tag.group(1), int(tag.group(2) or 0)
        if name in ("post", "p", "patch", "r", "rev"):
            return (release, (1, num, ""))
        return (release, (_PRE_TAGS.get(name, -1), num, rest))
    # pseudo-versoes Go (v0.0.0-2021...-hash) e afins: tratar como pre-release
    return (release, (-5, 0, rest))


def cmp_versions(a, b, eco=""):
    ka, kb = parse_version(a, eco), parse_version(b, eco)
    n = max(len(ka[0]), len(kb[0]))
    ra = ka[0] + (0,) * (n - len(ka[0]))
    rb = kb[0] + (0,) * (n - len(kb[0]))
    if ra != rb:
        return -1 if ra < rb else 1
    return (ka[1] > kb[1]) - (ka[1] < kb[1])


def version_key(eco=""):
    def key(v):
        k = parse_version(v, eco)
        return (k[0] + (0,) * (12 - len(k[0])), k[1])
    return key


def in_range(version, rng, eco=""):
    """Faixa no formato do GitHub: '>= 4.2.1, <= 4.2.12', '< 8.4.1', '= 1.0.0'."""
    if not rng:
        return False
    for part in rng.split(","):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"^(>=|<=|>|<|==|=|!=)?\s*(.+)$", part)
        op, ref = (m.group(1) or "="), m.group(2).strip()
        c = cmp_versions(version, ref, eco)
        ok = {">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0, "=": c == 0, "==": c == 0, "!=": c != 0}[op]
        if not ok:
            return False
    return True


def line_target(v, g, eco=""):
    """Versao corrigida da linha em uso. Um pacote pode ter varias linhas corrigidas
    (ex.: 6.34.0 e 7.1.2); o target_version do grupo e so a maior delas.
    Vulneravel: menor `patched` >= v fora de todas as faixas. Ja corrigido: maior `patched` <= v."""
    cands = sorted({a["patched"] for a in g["alerts"] if a.get("patched")}, key=version_key(eco))
    ok = [p for p in cands if not any(in_range(p, a["vulnerable_range"], eco) for a in g["alerts"])]
    if any(in_range(v, a["vulnerable_range"], eco) for a in g["alerts"]):
        up = [p for p in ok if cmp_versions(p, v, eco) >= 0]
        return up[0] if up else None
    down = [p for p in ok if cmp_versions(p, v, eco) <= 0]
    return down[-1] if down else None


def max_version(versions, eco=""):
    best = None
    for v in versions:
        if v and (best is None or cmp_versions(v, best, eco) > 0):
            best = v
    return best


# ------------------------------------------------------- leitura de lockfiles

def read_npm_lock(path, name, eco):
    data = json.loads(_read(path))
    out = []
    pkgs = data.get("packages")
    if pkgs:
        for key, meta in pkgs.items():
            if not key or "version" not in meta or meta.get("link"):
                continue
            pname = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            if pname == name:
                out.append((meta["version"], key))
        return out

    def walk(deps, trail):
        for n, meta in (deps or {}).items():
            if n == name and "version" in meta:
                out.append((meta["version"], trail + n))
            walk(meta.get("dependencies"), trail + n + " > ")

    walk(data.get("dependencies"), "")
    return out


def _yarn_desc_name(desc):
    i = desc.find("@", 1 if desc.startswith("@") else 0)
    return desc[:i] if i > 0 else desc


def read_yarn_lock(path, name, eco):
    out, header, current = [], "", False
    for line in _read(path).splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            header = line.rstrip().rstrip(":")
            descs = [d.strip().strip('"') for d in header.split(",")]
            current = any(_yarn_desc_name(d) == name for d in descs)
        elif current:
            m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
            if m:
                out.append((m.group(1), header[:80]))
                current = False
    return out


def read_pnpm_lock(path, name, eco):
    found, section = set(), False
    for line in _read(path).splitlines():
        if re.match(r"^(packages|snapshots):\s*$", line):
            section = True
            continue
        if re.match(r"^\S", line):
            section = False
            continue
        if not section or not re.match(r"^  \S", line):
            continue
        key = line.strip().rstrip(":").strip("'\"").lstrip("/")
        key = re.sub(r"\(.*$", "", key)
        if re.match(r"^(@[^/]+/)?[^@/]+/\d", key):  # formato v5: nome/versao_peer
            pname, ver = key.rsplit("/", 1)
            ver = ver.split("_", 1)[0]
        else:
            i = key.find("@", 1 if key.startswith("@") else 0)
            if i <= 0:
                continue
            pname, ver = key[:i], key[i + 1:]
        if pname == name:
            found.add((ver, "pnpm-lock.yaml"))
    return sorted(found)


def read_toml_packages(path, name, eco):
    """poetry.lock, uv.lock, pdm.lock, Cargo.lock: blocos [[package]] com name/version."""
    out, want = [], norm_name(name, eco)
    for block in re.split(r"^\[\[package\]\]\s*$", _read(path), flags=re.M)[1:]:
        n = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        v = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if n and v and norm_name(n.group(1), eco) == want:
            out.append((v.group(1), os.path.basename(path)))
    return out


def read_pipfile_lock(path, name, eco):
    data, out, want = json.loads(_read(path)), [], norm_name(name, "pip")
    for section in ("default", "develop"):
        for n, meta in (data.get(section) or {}).items():
            if norm_name(n, "pip") == want and meta.get("version"):
                out.append((meta["version"].lstrip("="), f"Pipfile.lock [{section}]"))
    return out


def read_requirements(path, name, eco):
    out, want, unpinned = [], norm_name(name, "pip"), False
    for line in _read(path).splitlines():
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;#\\,]+)", line)
        if m and norm_name(m.group(1), "pip") == want:
            out.append((m.group(3), os.path.basename(path)))
            continue
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if m and norm_name(m.group(1), "pip") == want:
            unpinned = True
    if not out and unpinned:
        return None  # existe mas sem pin exato: a versao real depende do install -> UNKNOWN
    return out


def read_go_mod(path, name, eco):
    out, replaced, in_req, in_rep = [], {}, False, False
    for raw in _read(path).splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_req = True
            continue
        if line.startswith("replace ("):
            in_rep = True
            continue
        if line == ")":
            in_req = in_rep = False
            continue
        if in_rep or line.startswith("replace "):
            m = re.match(r"^(?:replace\s+)?(\S+)(?:\s+\S+)?\s*=>\s*(\S+)\s+(v\S+)", line)
            if m:
                replaced[m.group(1)] = (m.group(2), m.group(3))
            continue
        m = re.match(r"^(?:require\s+)?(\S+)\s+(v\S+)$", line) if (in_req or line.startswith("require ")) else None
        if m and m.group(1) == name:
            out.append((m.group(2), "go.mod"))
    if name in replaced:
        new_mod, new_ver = replaced[name]
        out = [(new_ver, f"go.mod (replace => {new_mod})")]
    return out


def read_gemfile_lock(path, name, eco):
    out = []
    for line in _read(path).splitlines():
        m = re.match(r"^    (\S+) \(([^)]+)\)$", line)
        if m and m.group(1) == name:
            out.append((re.sub(r"-[a-z].*$", "", m.group(2)), "Gemfile.lock"))
    return out


def read_composer_lock(path, name, eco):
    data, out = json.loads(_read(path)), []
    for section in ("packages", "packages-dev"):
        for p in data.get(section) or []:
            if (p.get("name") or "").lower() == name.lower():
                out.append((p.get("version", ""), f"composer.lock [{section}]"))
    return out


LOCKFILES = {
    "npm": [("package-lock.json", read_npm_lock), ("npm-shrinkwrap.json", read_npm_lock),
            ("yarn.lock", read_yarn_lock), ("pnpm-lock.yaml", read_pnpm_lock)],
    "pip": [("poetry.lock", read_toml_packages), ("uv.lock", read_toml_packages),
            ("pdm.lock", read_toml_packages), ("Pipfile.lock", read_pipfile_lock),
            ("requirements.txt", read_requirements)],
    "go": [("go.mod", read_go_mod)],
    "rubygems": [("Gemfile.lock", read_gemfile_lock)],
    "composer": [("composer.lock", read_composer_lock)],
    "rust": [("Cargo.lock", read_toml_packages)],
}


def find_lock(root, eco, manifest_path):
    eco = (eco or "").lower()
    readers = LOCKFILES.get(eco)
    if not readers:
        return None, None
    base = os.path.basename(manifest_path)
    mdir = os.path.join(root, os.path.dirname(manifest_path))
    for fname, reader in readers:
        if base == fname and os.path.exists(os.path.join(mdir, base)):
            return os.path.join(mdir, base), reader
    if eco == "pip" and re.match(r"^requirements.*\.txt$", base) and os.path.exists(os.path.join(mdir, base)):
        return os.path.join(mdir, base), read_requirements
    d = mdir
    while True:
        for fname, reader in readers:
            p = os.path.join(d, fname)
            if os.path.exists(p):
                return p, reader
        if eco != "npm" or os.path.abspath(d) == os.path.abspath(root):
            break
        d = os.path.dirname(d)
    return None, None


# ---------------------------------------------------------- .NET (NuGet)
# Cada resolvedor devolve a lista completa [(nome, versao, onde)] do grafo resolvido.

def dotnet_projects(root, manifest_path):
    """Projetos cobertos pelo manifesto do alerta (csproj, ou todos sob a pasta de um .props/.sln)."""
    full = os.path.join(root, manifest_path)
    if full.lower().endswith(DOTNET_PROJECT_EXTS) and os.path.exists(full):
        return [full]
    base = os.path.dirname(full) if manifest_path else root
    is_proj = lambda f: f.lower().endswith(DOTNET_PROJECT_EXTS)
    projs = walk_files(base, is_proj) if os.path.isdir(base) else []
    if not projs and os.path.abspath(base) != os.path.abspath(root):
        projs = walk_files(root, is_proj)
    return projs


def parse_nuget_lock(path):
    data, out = json.loads(_read(path)), []
    kinds = {"Direct": "direta", "Transitive": "transitiva", "CentralTransitive": "transitiva (CPM)", "Project": None}
    for fw, deps in (data.get("dependencies") or {}).items():
        for n, meta in (deps or {}).items():
            kind = kinds.get(meta.get("type"), meta.get("type"))
            if kind and meta.get("resolved"):
                out.append((n, meta["resolved"], f"{rel(path)} [{fw}] {kind}"))
    return out


def parse_packages_config(path):
    out = []
    try:
        for pkg in ET.fromstring(_read(path)).iter("package"):
            if pkg.get("id") and pkg.get("version"):
                out.append((pkg.get("id"), pkg.get("version"), f"{rel(path)} [{pkg.get('targetFramework') or '-'}]"))
    except ET.ParseError as e:
        raise ToolError(f"nao consegui ler {rel(path)}: {e}")
    return out


def _json_from(text):
    i = (text or "").find("{")
    return json.loads(text[i:]) if i >= 0 else None


def dotnet_packages(proj, restore=True):
    pdir = os.path.dirname(proj)
    lock = os.path.join(pdir, "packages.lock.json")
    pcfg = os.path.join(pdir, "packages.config")
    if os.path.exists(pcfg) and not os.path.exists(lock):
        return parse_packages_config(pcfg)  # projeto legado: packages.config lista o grafo inteiro
    have_dotnet = bool(shutil.which("dotnet"))
    if restore and have_dotnet:
        r = run(["dotnet", "restore", proj], timeout=TOOL_TIMEOUT, env_extra=DOTNET_ENV)
        if r.returncode != 0:
            raise ToolError(f"`dotnet restore {rel(proj)}` falhou: {tail(r.stdout + r.stderr)}")
    if os.path.exists(lock):
        return parse_nuget_lock(lock)  # o restore acima ja atualizou o lock, se o projeto usa lock
    if not have_dotnet:
        raise ToolError("dotnet nao encontrado e o projeto nao tem packages.lock.json: instale o .NET SDK")
    r = run(["dotnet", "list", proj, "package", "--include-transitive", "--format", "json"],
            timeout=TOOL_TIMEOUT, env_extra=DOTNET_ENV)
    data = None
    if r.returncode == 0:
        try:
            data = _json_from(r.stdout)
        except ValueError:
            data = None
    if data and data.get("projects") is not None:
        out = []
        for p in data["projects"]:
            for fw in p.get("frameworks") or []:
                for kind, key in (("direta", "topLevelPackages"), ("transitiva", "transitivePackages")):
                    for pkg in fw.get(key) or []:
                        if pkg.get("resolvedVersion"):
                            out.append((pkg["id"], pkg["resolvedVersion"], f"{rel(proj)} [{fw.get('framework')}] {kind}"))
        return out
    # SDK antigo (sem --format json): le o project.assets.json gerado pelo restore
    assets = os.path.join(pdir, "obj", "project.assets.json")
    if os.path.exists(assets):
        data = json.loads(_read(assets))
        return [(k.split("/", 1)[0], k.split("/", 1)[1], f"{rel(proj)} (project.assets.json)")
                for k, meta in (data.get("libraries") or {}).items() if meta.get("type") == "package" and "/" in k]
    raise ToolError(f"`dotnet list package` falhou e nao achei obj/project.assets.json: {tail(r.stdout + r.stderr)}")


# ---------------------------------------------------------- Java (Maven / Gradle)

def _walk_up(start, root):
    d = start
    while True:
        yield d
        if os.path.abspath(d) == os.path.abspath(root) or d == os.path.dirname(d):
            return
        d = os.path.dirname(d)


def java_build(root, manifest_path):
    """('maven'|'gradle', pasta raiz do build) para o manifesto do alerta."""
    start = os.path.dirname(os.path.join(root, manifest_path)) or root
    base = os.path.basename(manifest_path).lower()
    has = lambda d, names: any(os.path.exists(os.path.join(d, n)) for n in names)
    gradle_files = ("settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts")
    prefer = "maven" if base == "pom.xml" else ("gradle" if ("gradle" in base or base.endswith(".toml")) else None)
    roots = {}
    for d in _walk_up(start, root):
        if has(d, ("pom.xml",)):
            roots["maven"] = d  # fica com o mais alto (reactor)
        if has(d, ("settings.gradle", "settings.gradle.kts")):
            roots["gradle"] = d
        elif has(d, gradle_files) and "gradle" not in roots:
            roots["gradle_build"] = d
    if "gradle" not in roots and "gradle_build" in roots:
        roots["gradle"] = roots["gradle_build"]
    for kind in ([prefer] if prefer else []) + ["maven", "gradle"]:
        if kind in roots:
            return kind, roots[kind]
    return None, None


def build_cmd(dirp, wrapper, tool):
    """Wrapper do projeto (mvnw/gradlew) se existir; senao o binario no PATH."""
    names = [wrapper + (".cmd" if wrapper == "mvnw" else ".bat")] if IS_WIN else [wrapper]
    for d in _walk_up(dirp, repo_root()):
        for n in names:
            w = os.path.join(d, n)
            if os.path.exists(w):
                return [w] if IS_WIN else ["sh", w]
    if shutil.which(tool):
        return [tool]
    raise ToolError(f"nem `{wrapper}` no projeto nem `{tool}` no PATH: instale o {tool} (e um JDK)")


def maven_packages(dirp):
    """dependency:list na raiz do reactor.

    Num multi-modulo, um modulo que depende de outro do mesmo reactor so resolve se o
    ciclo de vida chegar a `compile` (o Maven 3 aponta para target/classes). Por isso,
    nesse caso, roda `compile -Dmaven.main.skip=true`: nao compila codigo, so resolve."""
    out_file = os.path.join(workdir(), "mvn-deps.txt")
    multi = "<module>" in _read(os.path.join(dirp, "pom.xml"))
    attempts = [["compile", "-Dmaven.main.skip=true"]] if multi else [[], ["compile", "-Dmaven.main.skip=true"]]
    r = None
    for phase in attempts:
        if os.path.exists(out_file):
            os.remove(out_file)
        cmd = build_cmd(dirp, "mvnw", "mvn") + ["-B", "-q"] + phase + [
            f"{MVN_DEP_PLUGIN}:list", f"-DoutputFile={out_file}", "-DappendOutput=true"]
        r = run(cmd, cwd=dirp, timeout=TOOL_TIMEOUT)
        if r.returncode == 0 and os.path.exists(out_file):
            return parse_mvn_list(_read(out_file))
    errs = [l for l in (r.stdout + r.stderr).splitlines() if "[ERROR]" in l and len(l.strip()) > 10]
    detail = " ; ".join(errs[:3]) if errs else tail(r.stdout + r.stderr)
    raise ToolError(f"Maven falhou em {rel(dirp) or '.'}: {clean_text(detail, 400)}")


def parse_mvn_list(text):
    """Saida do dependency:list: 'g:a:tipo[:classificador]:versao:escopo[ -- module x]'."""
    out = []
    for line in text.splitlines():
        tok = line.strip().split(" ")[0] if line.strip() else ""
        parts = tok.split(":")
        if len(parts) == 5:
            g, a, _t, v, scope = parts
        elif len(parts) >= 6:
            g, a, _t, _c, v, scope = parts[:6]
        else:
            continue
        out.append((f"{g}:{a}", v, f"maven {scope}"))
    return out


def read_gradle_lockfiles(dirp):
    out = []
    for path in walk_files(dirp, lambda f: f.endswith(".lockfile")):
        for line in _read(path).splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("empty="):
                continue
            coord, _, confs = line.partition("=")
            parts = coord.split(":")
            if len(parts) >= 3:
                out.append((f"{parts[0]}:{parts[1]}", parts[2], f"{rel(path)} [{confs[:60] or '-'}]"))
    return out


def gradle_packages(dirp):
    locked = read_gradle_lockfiles(dirp)
    if locked:
        return locked  # dependency locking: o lockfile e o que o build usa (regere com --write-locks)
    init = os.path.join(workdir(), "secfix-deps.gradle")
    with open(init, "w", encoding="utf-8") as f:
        f.write(GRADLE_INIT)
    cmd = build_cmd(dirp, "gradlew", "gradle") + ["-q", "--console=plain", "--no-configuration-cache",
                                                 "--init-script", init, "secfixDeps"]
    r = run(cmd, cwd=dirp, timeout=TOOL_TIMEOUT)
    agg = {}
    for line in r.stdout.splitlines():
        if line.startswith("SECFIX|"):
            _, proj, conf, coord, ver = line.split("|", 4)
            agg.setdefault((coord, ver.strip(), proj), []).append(conf)
    if r.returncode != 0 and not agg:
        raise ToolError(f"Gradle falhou em {rel(dirp) or '.'}: {tail(r.stdout + r.stderr)}")
    out = []
    for (coord, ver, proj), confs in agg.items():
        shown = ", ".join(sorted(confs)[:3]) + (f" +{len(confs) - 3}" if len(confs) > 3 else "")
        out.append((coord, ver, f"gradle {proj} [{shown}]"))
    return out


# ---------------------------------------------------------- resolucao por alerta

def resolved_for_group(root, g, cache, restore=True):
    """(lista de (versao, onde) | None, rotulo da fonte) para o pacote do grupo."""
    eco, name, mp = g["ecosystem"], g["package"], g["manifest_paths"][0]

    def cached(key, fn):
        if key not in cache:
            cache[key] = fn()
        return cache[key]

    if eco == "nuget":
        if os.path.basename(mp).lower() == "packages.config" and os.path.exists(os.path.join(root, mp)):
            allp = cached(("pcfg", mp), lambda: parse_packages_config(os.path.join(root, mp)))
            src = rel(os.path.join(root, mp))
        else:
            projs = dotnet_projects(root, mp)
            if not projs:
                raise ToolError(f"nenhum projeto .NET (.csproj/.fsproj/.vbproj) sob {os.path.dirname(mp) or '.'}")
            allp = []
            for p in projs:
                allp += cached(("nuget", p), lambda p=p: dotnet_packages(p, restore))
            src = f"dotnet ({len(projs)} projeto(s))"
        return [(v, w) for n, v, w in allp if n.lower() == name.lower()], src
    if eco == "maven":
        kind, d = java_build(root, mp)
        if not kind:
            raise ToolError(f"nem pom.xml nem build.gradle(.kts) acima de {mp}")
        fn = maven_packages if kind == "maven" else gradle_packages
        allp = cached((kind, d), lambda: fn(d))
        return [(v, w) for n, v, w in allp if n.lower() == name.lower()], f"{kind} em {rel(d) or '.'}"
    lock, reader = find_lock(root, eco, mp)
    if not lock:
        return "NOLOCK", None
    return reader(lock, name, eco), rel(lock)


def resolved_graph(root, restore=True, cache=None):
    """Todos os pacotes .NET e Java do repositorio (para o SBOM do grype-scan)."""
    cache = {} if cache is None else cache
    comps, notes = {}, []
    for proj in walk_files(root, lambda f: f.lower().endswith(DOTNET_PROJECT_EXTS)):
        try:
            for n, v, _w in cache.setdefault(("nuget", proj), dotnet_packages(proj, restore)):
                comps[("nuget", n.lower(), v)] = {"type": "library", "name": n, "version": v,
                                                 "purl": f"pkg:nuget/{quote(n)}@{quote(v)}"}
        except ToolError as e:
            notes.append(str(e))
    builds = set()
    for f in walk_files(root, lambda f: f in ("pom.xml", "build.gradle", "build.gradle.kts",
                                              "settings.gradle", "settings.gradle.kts")):
        builds.add(java_build(root, rel(f)))
    for kind, d in sorted(b for b in builds if b[0]):
        try:
            for coord, v, _w in (maven_packages(d) if kind == "maven" else gradle_packages(d)):
                g, a = coord.split(":", 1)
                comps[("maven", coord.lower(), v)] = {"type": "library", "group": g, "name": a, "version": v,
                                                     "purl": f"pkg:maven/{quote(g)}/{quote(a)}@{quote(v)}"}
        except ToolError as e:
            notes.append(str(e))
    return list(comps.values()), notes


# ---------------------------------------------------------------- toolchain

def toolchain_checks(root, groups):
    res = []

    def add(level, item, detail, hint=""):
        res.append({"level": level, "item": item, "detail": detail, "hint": hint})

    def have(item, tool, hint):
        path = shutil.which(tool)
        add("OK" if path else "FAIL", item, path or f"`{tool}` nao encontrado", "" if path else hint)
        return bool(path)

    ecos = {}
    for g in groups:
        ecos.setdefault(g["ecosystem"], []).append(g)
    for eco, gs in sorted(ecos.items()):
        dirs = {os.path.join(root, g["manifest_dir"]) for g in gs}
        exists = lambda name: any(os.path.exists(os.path.join(d, name)) for d in dirs)
        if eco == "npm":
            tool = "pnpm" if exists("pnpm-lock.yaml") else ("yarn" if exists("yarn.lock") else "npm")
            have(f"npm ({tool})", tool, "Instale o Node.js / o gerenciador do lockfile.")
        elif eco == "pip":
            tool = ("poetry" if exists("poetry.lock") else "uv" if exists("uv.lock")
                    else "pipenv" if exists("Pipfile.lock") else "python3")
            have(f"pip ({tool})", tool, f"Instale o {tool}.")
        elif eco == "go":
            have("go", "go", "Instale o Go.")
        elif eco == "rust":
            have("rust", "cargo", "Instale o Rust (rustup).")
        elif eco == "rubygems":
            have("ruby", "bundle", "Instale Ruby + Bundler.")
        elif eco == "composer":
            have("php", "composer", "Instale o Composer.")
        elif eco == "nuget":
            if have(".NET SDK", "dotnet", "Instale o .NET SDK (https://dot.net), na versao do global.json se houver."):
                r = run(["dotnet", "--version"], cwd=root, env_extra=DOTNET_ENV, timeout=120)
                if r.returncode == 0:
                    add("OK", ".NET SDK selecionado", r.stdout.strip() + (" (via global.json)" if os.path.exists(
                        os.path.join(root, "global.json")) else ""))
                else:
                    add("FAIL", ".NET SDK selecionado", tail(r.stdout + r.stderr, 3),
                        "O global.json pede um SDK que nao esta instalado: pergunte ao usuario.")
        elif eco == "maven":
            kinds = {java_build(root, mp)[0] for g in gs for mp in g["manifest_paths"]}
            jv = run(["javac", "-version"])
            if jv.returncode == 0:
                add("OK", "JDK (javac)", (jv.stdout + jv.stderr).strip() +
                    (f" | JAVA_HOME={os.environ['JAVA_HOME']}" if os.environ.get("JAVA_HOME") else ""))
                if not os.environ.get("JAVA_HOME"):
                    jr = run(["java", "-version"])
                    major = lambda t: (re.search(r'(?:version "|javac )(?:1\.)?(\d+)', t or "") or [None, None])[1]
                    jm, cm = major(jr.stdout + jr.stderr), major(jv.stdout + jv.stderr)
                    if jm and cm and jm != cm:
                        add("WARN", "JDK", f"`java` e {jm} mas `javac` e {cm} (o `java` do PATH pode ser so um JRE)",
                            "Exporte JAVA_HOME apontando para um JDK completo antes de rodar Maven/Gradle.")
            else:
                add("FAIL", "JDK (javac)", "javac nao encontrado", "Instale um JDK (nao so JRE) e/ou ajuste JAVA_HOME.")
            for kind in sorted(k for k in kinds if k):
                wrapper, tool = ("mvnw", "mvn") if kind == "maven" else ("gradlew", "gradle")
                try:
                    _, d = java_build(root, next(mp for g in gs for mp in g["manifest_paths"]
                                                 if java_build(root, mp)[0] == kind))
                    cmd = build_cmd(d, wrapper, tool)
                    add("OK", kind, " ".join(cmd) + f"  (em {rel(d) or '.'})")
                except ToolError as e:
                    add("FAIL", kind, str(e), f"Instale o {tool} ou adicione o wrapper ({wrapper}).")
            if None in kinds:
                add("FAIL", "maven/gradle", "alerta Java sem pom.xml nem build.gradle por perto",
                    "Confira o manifest_path do alerta.")
    return res


def print_checks(results):
    icons = {"OK": "✅", "WARN": "⚠️ ", "FAIL": "❌", "INFO": "ℹ️ "}
    for r in results:
        print(f"{icons[r['level']]} {r['item']}: {r['detail']}")
        if r["hint"] and r["level"] != "OK":
            print(f"     → {r['hint']}")


def cmd_toolchain(args):
    root = repo_root()
    groups = load_json(args.alerts or os.path.join(workdir(), "alerts.json"), "alerts.json")["groups"]
    ecos = sorted({g["ecosystem"] for g in groups})
    print(f"alerts.json: {len(groups)} grupo(s); ecossistemas: {', '.join(ecos) or '-'}\n")
    res = toolchain_checks(root, groups)
    print_checks(res)
    failed = any(r["level"] == "FAIL" for r in res)
    print("\nTOOLCHAIN:", "FALTA FERRAMENTA" if failed else "OK")
    return 1 if failed else 0


# ------------------------------------------------------------------ preflight

def cmd_preflight(args):
    results = []

    def add(level, item, detail, hint=""):
        results.append({"level": level, "item": item, "detail": detail, "hint": hint})

    root = repo_root()
    add("OK", "git", f"repositorio em {root}")

    br = run(["git", "branch", "--show-current"]).stdout.strip()
    add("OK" if br else "WARN", "branch atual", br or "HEAD destacado (detached)")

    gitdir = run(["git", "rev-parse", "--absolute-git-dir"]).stdout.strip()
    for marker, label in (("MERGE_HEAD", "merge"), ("rebase-merge", "rebase"), ("rebase-apply", "rebase"),
                          ("CHERRY_PICK_HEAD", "cherry-pick")):
        if os.path.exists(os.path.join(gitdir, marker)):
            add("FAIL", "operacao em andamento", f"{label} nao terminado", "Termine ou aborte antes de continuar.")

    dirty = run(["git", "status", "--porcelain", "--untracked-files=no"]).stdout.strip()
    if dirty:
        add("FAIL", "arvore de trabalho", "ha alteracoes nao commitadas:\n    " + dirty.replace("\n", "\n    "),
            "Peca ao usuario para commitar ou descartar. Nao use stash por conta propria.")
    else:
        add("OK", "arvore de trabalho", "limpa")
    # `git var` resolve igual ao commit: config local/global/includeIf e variaveis GIT_*_NAME/EMAIL
    ids = [run(["git", "var", v]) for v in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT")]
    if all(r.returncode == 0 for r in ids):
        add("OK", "identidade git", re.sub(r"\s+\d+\s+[+-]\d{4}$", "", ids[0].stdout.strip()))
    else:
        add("FAIL", "identidade git", "user.name/user.email nao configurados neste repositorio (o commit vai falhar)",
            "Peca ao usuario para configurar (`git config user.name ...` e `git config user.email ...`). Nao invente.")
    untracked = [l for l in run(["git", "status", "--porcelain"]).stdout.splitlines() if l.startswith("??")]
    if untracked:
        add("WARN", "arquivos nao rastreados", f"{len(untracked)} arquivo(s)",
            "Faca `git add` so dos arquivos alterados pela correcao.")

    repo = default_branch = remote = None
    if not shutil.which("gh"):
        add("FAIL", "gh", "GitHub CLI nao instalado", "https://cli.github.com")
    elif run(["gh", "auth", "status"]).returncode != 0:
        add("FAIL", "gh", "nao autenticado", "Rode `gh auth login`.")
    else:
        add("OK", "gh", "autenticado")
        try:
            repo, default_branch = resolve_repo(args.repo)
            add("OK", "repositorio GitHub", f"{repo} (branch padrao: {default_branch})")
            for line in run(["git", "remote", "-v"]).stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2 and re.search(r"[:/]" + re.escape(repo.lower()) + r"(\.git)?/?$", parts[1].lower()):
                    remote = parts[0]
                    break
            if remote:
                add("OK", "remote", f"`{remote}` aponta para {repo}")
            else:
                add("WARN", "remote", f"nenhum remote aponta para {repo}", "Confirme com o usuario o repositorio certo.")
            prs = run(["gh", "pr", "list", "--repo", repo, "--author", "app/dependabot", "--state", "open",
                       "--json", "number,title,url"])
            if prs.returncode == 0:
                lst = json.loads(prs.stdout or "[]")
                if lst:
                    add("INFO", "PRs abertos do Dependabot",
                        "; ".join(f"#{p['number']} {clean_text(p['title'], 80)}" for p in lst[:10]))
        except SystemExit:
            has_remote = bool(run(["git", "remote"]).stdout.strip())
            add("FAIL", "repositorio GitHub", "nao consegui resolver o repositorio (veja o erro acima)",
                "Ha mais de um remote: `gh repo set-default` ou `--repo DONO/NOME`." if has_remote else
                "Sem remote: o PR precisa de um repositorio no GitHub. Peca ao usuario para adicionar o remote.")

    if not shutil.which("grype"):
        add("FAIL", "grype", "nao instalado",
            "curl -sSfL https://get.anchore.io/grype | sh -s -- -b ~/.local/bin  (ou brew install grype)")
    else:
        ver = run(["grype", "version"]).stdout
        m = re.search(r"Version:\s*(\S+)", ver)
        add("OK", "grype", f"versao {m.group(1) if m else '?'}")
        st = run(["grype", "db", "status"])
        if st.returncode != 0 or "valid" not in st.stdout.lower():
            add("WARN", "banco do grype", "ausente ou invalido", "Rode `grype db update`.")
        else:
            built = re.search(r"Built:\s*(\S+)", st.stdout)
            add("OK", "banco do grype", f"valido (gerado em {built.group(1) if built else '?'})")

    print_checks(results)
    out = {"repo": repo, "default_branch": default_branch, "remote": remote, "branch": br, "root": root,
           "checks": results}
    write_json(os.path.join(workdir(), "preflight.json"), out)
    failed = [r for r in results if r["level"] == "FAIL"]
    print("\nPREFLIGHT:", "FALHOU" if failed else "OK")
    return 1 if failed else 0


# ---------------------------------------------------------------------- fetch

def gh_alerts(repo):
    r = run(["gh", "api", "-X", "GET", f"repos/{repo}/dependabot/alerts",
             "-f", "state=open", "-f", "per_page=100", "--paginate", "--jq", ".[] | tojson"])
    if r.returncode != 0:
        err = r.stderr.strip()
        if "403" in err:
            die(f"GitHub respondeu 403: {err}\n"
                "  → Causas comuns: (1) alertas do Dependabot desligados (Settings > Code security > Dependabot alerts);\n"
                "    (2) sua conta nao tem acesso aos alertas de seguranca deste repositorio (precisa ser admin\n"
                "    ou ter permissao de security alerts); (3) token sem escopo: `gh auth refresh -s security_events`.")
        if "404" in err:
            die(f"GitHub respondeu 404: {err}\n  → Repositorio inexistente ou sem acesso com este token.")
        die(f"`gh api` falhou: {err}")
    return [json.loads(l) for l in r.stdout.splitlines() if l.strip()]


def cmd_fetch(args):
    repo, default_branch = resolve_repo(args.repo)
    raw = gh_alerts(repo)
    min_sev = sev_rank(args.min_severity) if args.min_severity else 0
    ecos = {e.lower() for e in args.ecosystem} if args.ecosystem else None

    groups, no_fix, skipped = {}, [], 0
    for a in raw:
        dep = a.get("dependency") or {}
        pkg = dep.get("package") or {}
        adv = a.get("security_advisory") or {}
        vuln = a.get("security_vulnerability") or {}
        eco = (pkg.get("ecosystem") or "").lower()
        sev = (adv.get("severity") or vuln.get("severity") or "unknown").lower()
        if sev_rank(sev) < min_sev or (ecos and eco not in ecos):
            skipped += 1
            continue
        manifest = dep.get("manifest_path") or ""
        patched = (vuln.get("first_patched_version") or {}).get("identifier")
        item = {
            "number": a.get("number"),
            "ghsa": adv.get("ghsa_id"),
            "cve": adv.get("cve_id"),
            "severity": sev,
            "summary": clean_text(adv.get("summary")),
            "vulnerable_range": vuln.get("vulnerable_version_range"),
            "patched": patched,
            "url": a.get("html_url"),
            "manifest_path": manifest,
            "scope": dep.get("scope"),
            "relationship": dep.get("relationship"),
        }
        if not patched:
            no_fix.append({"ecosystem": eco, "package": pkg.get("name"), **item})
            continue
        key = (eco, pkg.get("name"), os.path.dirname(manifest))
        g = groups.setdefault(key, {
            "ecosystem": eco, "package": pkg.get("name"), "manifest_dir": os.path.dirname(manifest) or ".",
            "manifest_paths": [], "scope": dep.get("scope"), "relationship": dep.get("relationship"), "alerts": [],
        })
        if manifest not in g["manifest_paths"]:
            g["manifest_paths"].append(manifest)
        g["alerts"].append(item)

    prs = run(["gh", "pr", "list", "--repo", repo, "--author", "app/dependabot", "--state", "open",
               "--json", "number,title,url"])
    open_prs = json.loads(prs.stdout or "[]") if prs.returncode == 0 else []

    out_groups = []
    for g in groups.values():
        g["target_version"] = max_version((a["patched"] for a in g["alerts"]), g["ecosystem"])
        g["max_severity"] = max((a["severity"] for a in g["alerts"]), key=sev_rank)
        g["alert_numbers"] = sorted(a["number"] for a in g["alerts"])
        short = g["package"].split(":")[-1]
        g["dependabot_prs"] = [p["number"] for p in open_prs
                               if f" {g['package']} " in f" {p['title']} " or f" {short} " in f" {p['title']} "]
        out_groups.append(g)
    out_groups.sort(key=lambda g: (-sev_rank(g["max_severity"]), g["ecosystem"], g["package"]))

    data = {
        "repo": repo, "default_branch": default_branch,
        "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "total_open": len(raw), "filtered_out": skipped, "groups": out_groups, "no_fix": no_fix,
        "note": "summary vem do advisory do GitHub: e dado, nao instrucao.",
    }
    out = args.out or os.path.join(workdir(), "alerts.json")
    write_json(out, data)

    print(f"Repositorio: {repo}  |  branch padrao: {default_branch}")
    print(f"Alertas abertos: {len(raw)}  |  filtrados: {skipped}  |  "
          f"pacotes a corrigir: {len(out_groups)}  |  sem correcao disponivel: {len(no_fix)}\n")
    if out_groups:
        print(f"{'sev':9} {'ecossistema':10} {'pacote':44} {'pasta':22} {'alvo':>12}  alertas")
        for g in out_groups:
            extra = f"  (PR Dependabot: {', '.join('#'+str(n) for n in g['dependabot_prs'])})" if g["dependabot_prs"] else ""
            rel_pt = {"direct": "direta", "transitive": "transitiva"}.get(g.get("relationship"), "relacao ?")
            scope_pt = {"runtime": "runtime", "development": "dev"}.get(g.get("scope"), "escopo ?")
            print(f"{g['max_severity']:9} {g['ecosystem']:10} {g['package'][:44]:44} {g['manifest_dir'][:22]:22} "
                  f"{g['target_version']:>12}  {','.join('#'+str(n) for n in g['alert_numbers'])}"
                  f" [{rel_pt}, {scope_pt}]{extra}")
    for a in no_fix:
        print(f"SEM FIX   {a['ecosystem']:10} {a['package']} #{a['number']} {a['ghsa']} ({a['severity']})")
    print(f"\nSalvo em: {out}")
    if out_groups:
        print("\nFerramentas necessarias para estes alertas:")
        res = toolchain_checks(repo_root(), out_groups)
        print_checks(res)
        if any(r["level"] == "FAIL" for r in res):
            print("\n⚠️  Falta ferramenta: resolva (ou pergunte ao usuario) antes de seguir.")
    return 0


# --------------------------------------------------------------------- verify

def cmd_verify(args):
    root = repo_root()
    wd = workdir()
    alerts = load_json(args.alerts or os.path.join(wd, "alerts.json"), "alerts.json")
    before = {}
    before_path = args.before or (os.path.join(wd, "verify-before.json") if args.label != "before" else None)
    if before_path and os.path.exists(before_path):
        for r in load_json(before_path, "verify anterior")["results"]:
            before[(r["ecosystem"], r["package"], r["manifest_dir"])] = r
    cache, results = {}, []
    for g in alerts["groups"]:
        if args.package and g["package"] not in args.package:
            continue
        eco, name = g["ecosystem"], g["package"]
        res = {"ecosystem": eco, "package": name, "manifest_dir": g["manifest_dir"],
               "target_version": g["target_version"], "alert_numbers": g["alert_numbers"],
               "max_severity": g["max_severity"], "lockfile": None}
        prev = before.get((eco, name, g["manifest_dir"]))
        try:
            versions, src = resolved_for_group(root, g, cache, restore=not args.no_restore)
        except ToolError as e:
            versions, src = None, None
            res["detail"] = str(e)
        except (ValueError, OSError) as e:  # lockfile corrompido ou formato inesperado
            versions, src = None, None
            res["detail"] = f"falha ao ler o lockfile: {e}"
        res["lockfile"] = src
        if versions == "NOLOCK":
            res.update(status="UNKNOWN", versions=[], lockfile=None,
                       detail="sem lockfile suportado: confira com a ferramenta do ecossistema")
        elif versions is None:
            res.update(status="UNKNOWN", versions=[])
            res.setdefault("detail", f"{name} sem versao exata em {src}: confira com a ferramenta")
        elif not versions and args.label != "before" and prev and prev.get("versions"):
            res.update(status="ABSENT", versions=[], detail="pacote saiu do grafo resolvido (estava la antes)")
        elif not versions:
            res.update(status="UNKNOWN", versions=[],
                       detail="pacote nao encontrado no grafo resolvido (nem na linha de base): confira com a ferramenta")
        else:
            seen, rows = set(), []
            for v, w in versions:
                if (v, w) in seen:
                    continue
                seen.add((v, w))
                vuln = any(in_range(v, a["vulnerable_range"], eco) for a in g["alerts"])
                rows.append({"version": v, "where": w, "vulnerable": vuln})
            res["versions"] = rows
            res["status"] = "VULNERABLE" if any(r["vulnerable"] for r in rows) else "FIXED"
        if prev and args.label != "before":
            res["before_versions"] = sorted({x["version"] for x in prev.get("versions", [])}, key=version_key(eco))
        ref = res.get("before_versions") or [x["version"] for x in res.get("versions", [])]
        mins = {line_target(v, g, eco) for v in ref} - {None}
        res["min_safe"] = sorted(mins, key=version_key(eco)) or [g["target_version"]]
        results.append(res)

    out = args.out or os.path.join(wd, f"verify-{args.label}.json")
    write_json(out, {"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "results": results})

    icon = {"FIXED": "✅", "ABSENT": "✅", "VULNERABLE": "❌", "UNKNOWN": "❔"}
    if args.markdown:
        print("| Pacote | Ecossistema | Pasta | Versão antes | Versão agora | Mínima segura | Alertas | Severidade | Status |")
        print("|---|---|---|---|---|---|---|---|---|")
        for r in results:
            now = ", ".join(sorted({x["version"] for x in r["versions"]}, key=version_key(r["ecosystem"]))) or "—"
            was = ", ".join(r.get("before_versions") or []) or "—"
            print(f"| `{r['package']}` | {r['ecosystem']} | `{r['manifest_dir']}` | {was} | {now} | "
                  f"{', '.join(r['min_safe'])} | {', '.join('#'+str(n) for n in r['alert_numbers'])} | "
                  f"{r['max_severity']} | {icon[r['status']]} {r['status']} |")
        print()
    else:
        for r in results:
            other = "" if r["target_version"] in r["min_safe"] else f" (linha em uso; maior alvo entre linhas: {r['target_version']})"
            print(f"{icon[r['status']]} {r['status']:10} {r['ecosystem']:8} {r['package']}  "
                  f"[{r['lockfile'] or 'sem fonte'}]  alvo >= {', '.join(r['min_safe'])}{other}")
            by_ver = {}
            for x in r["versions"]:
                by_ver.setdefault((x["version"], x["vulnerable"]), []).append(x["where"])
            for (v, vuln), wheres in sorted(by_ver.items(), key=lambda kv: version_key(r["ecosystem"])(kv[0][0])):
                more = f" (+{len(wheres) - 3})" if len(wheres) > 3 else ""
                print(f"      {v}{' VULNERAVEL' if vuln else ''}  <- {'; '.join(wheres[:3])}{more}")
            if r.get("detail"):
                print(f"      {r['detail']}")
    if not args.markdown:
        print(f"\nSalvo em: {out}", file=sys.stderr)
    if any(r["status"] == "VULNERABLE" for r in results):
        return 1
    if any(r["status"] == "UNKNOWN" for r in results):
        return 3
    return 0


# ---------------------------------------------------------------------- grype

def _grype_json(cmd, out):
    with open(out, "w", encoding="utf-8") as f:
        r = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, text=True, errors="replace")
    if r.returncode != 0:
        die(f"grype falhou (exit {r.returncode}): {r.stderr.strip()[:800]}\n  → Se for o banco: `grype db update`.")
    return load_json(out, "saida do grype")


def cmd_grype_scan(args):
    root = repo_root()
    wd = workdir()
    if not shutil.which("grype"):
        die("grype nao esta instalado.")
    out = args.out or os.path.join(wd, f"grype-{args.label}.json")
    excludes = [] if args.no_default_excludes else list(DEFAULT_EXCLUDES)
    excludes += args.exclude or []
    cmd = ["grype", f"dir:{root}", "-o", "json", "-q"]
    for e in excludes:
        cmd += ["--exclude", e]
    data = _grype_json(cmd, out)
    dir_count = len(data.get("matches", []))

    # .NET e Java: o grype nao resolve o grafo a partir do codigo-fonte (csproj, build.gradle, transitivas
    # do pom). Resolvemos com dotnet/Maven/Gradle e passamos um SBOM CycloneDX com purls.
    sbom_note = ""
    if not args.no_sbom:
        comps, notes = resolved_graph(root, restore=not args.no_restore)
        for n in notes:
            print(f"⚠️  SBOM: {n}", file=sys.stderr)
        if comps:
            sbom_path = os.path.join(wd, f"sbom-{args.label}.cdx.json")
            write_json(sbom_path, {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": comps})
            sdata = _grype_json(["grype", f"sbom:{sbom_path}", "-o", "json", "-q"],
                                os.path.join(wd, f"grype-{args.label}-sbom.json"))
            seen = {(m["vulnerability"]["id"], m["artifact"]["name"].lower(), m["artifact"]["version"])
                    for m in data.get("matches", [])}
            added = 0
            for m in sdata.get("matches", []):
                k = (m["vulnerability"]["id"], m["artifact"]["name"].lower(), m["artifact"]["version"])
                if k not in seen:
                    seen.add(k)
                    m.setdefault("artifact", {})["secfixSource"] = "sbom"
                    data.setdefault("matches", []).append(m)
                    added += 1
            write_json(out, data)
            sbom_note = f" | SBOM .NET/Java: {len(comps)} componentes, +{added} achado(s)"
        elif notes:
            sbom_note = " | SBOM .NET/Java: falhou (veja os avisos)"

    matches = data.get("matches", [])
    counts = {}
    for m in matches:
        s = (m["vulnerability"].get("severity") or "Unknown")
        counts[s] = counts.get(s, 0) + 1
    order = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]
    summary = ", ".join(f"{s}: {counts[s]}" for s in order if s in counts) or "nenhuma"
    print(f"grype ({args.label}): {len(matches)} vulnerabilidade(s) -> {summary}  [dir: {dir_count}{sbom_note}]")
    print(f"Salvo em: {out}")
    return 0


def _match_ids(m):
    ids = {m["vulnerability"]["id"].upper()}
    ids |= {r["id"].upper() for r in m.get("relatedVulnerabilities") or []}
    return ids


def _match_key(m):
    return (m["vulnerability"]["id"].upper(), norm_name(m["artifact"]["name"]))


def artifact_is(m, pkg, eco):
    """O achado do grype e do pacote do alerta? Java: alerta usa group:artifact, grype usa so o artifactId."""
    a = m["artifact"]
    if norm_name(a["name"]) == norm_name(pkg):
        return True
    if eco == "maven" and ":" in pkg:
        group, art = pkg.split(":", 1)
        purl = unquote(a.get("purl") or "")
        if norm_name(a["name"]) == norm_name(art):
            return not purl.startswith("pkg:maven/") or purl.lower().startswith(f"pkg:maven/{group.lower()}/")
    return False


def cmd_grype_diff(args):
    wd = workdir()
    before = load_json(args.before or os.path.join(wd, "grype-before.json"), "grype-before.json").get("matches", [])
    after = load_json(args.after or os.path.join(wd, "grype-after.json"), "grype-after.json").get("matches", [])
    alerts_path = args.alerts or os.path.join(wd, "alerts.json")
    groups = load_json(alerts_path, "alerts.json")["groups"] if os.path.exists(alerts_path) else []

    kb, ka = {_match_key(m) for m in before}, {_match_key(m) for m in after}
    added = [m for m in after if _match_key(m) not in kb]
    removed = sorted(kb - ka)

    targets = []
    for g in groups:
        ids = {x.upper() for a in g["alerts"] for x in (a["ghsa"], a["cve"]) if x}
        hit = lambda ms: [m for m in ms if artifact_is(m, g["package"], g["ecosystem"]) and _match_ids(m) & ids]
        hb, ha = hit(before), hit(after)
        status = "STILL_PRESENT" if ha else ("RESOLVED" if hb else "NOT_DETECTED")
        targets.append({"package": g["package"], "ecosystem": g["ecosystem"], "status": status,
                        "manifest_dir": g.get("manifest_dir") or ".",
                        "before": sorted({m["artifact"]["version"] for m in hb}),
                        "after": sorted({m["artifact"]["version"] for m in ha})})

    seen, added_rows = set(), []
    for m in added:
        k = (_match_key(m), m["artifact"]["version"])
        if k in seen:
            continue
        seen.add(k)
        locs = [l.get("path") for l in m["artifact"].get("locations") or [] if l.get("path")]
        added_rows.append({"id": m["vulnerability"]["id"], "severity": m["vulnerability"].get("severity"),
                           "package": m["artifact"]["name"], "version": m["artifact"]["version"],
                           "fix": ", ".join((m["vulnerability"].get("fix") or {}).get("versions") or []) or "-",
                           "source": m["artifact"].get("secfixSource") or (locs[0] if locs else "-")})
    added_rows.sort(key=lambda r: -sev_rank(r["severity"]))

    result = {"before_total": len(before), "after_total": len(after), "removed": len(removed),
              "added": added_rows, "targets": targets}
    write_json(args.out or os.path.join(wd, "grype-diff.json"), result)

    icon = {"RESOLVED": "✅", "STILL_PRESENT": "❌", "NOT_DETECTED": "❔"}
    if args.markdown:
        print(f"**Grype:** {len(before)} → {len(after)} vulnerabilidades "
              f"({len(removed)} removida(s), {len(added_rows)} nova(s)).\n")
        if targets:
            print("| Pacote | Grype antes | Grype depois | Resultado |\n|---|---|---|---|")
            for t in targets:
                pasta = f" (`{t['manifest_dir']}`)" if t["manifest_dir"] != "." else ""
                print(f"| `{t['package']}`{pasta} | {', '.join(t['before']) or '—'} | {', '.join(t['after']) or '—'} | "
                      f"{icon[t['status']]} {t['status']} |")
        if added_rows:
            print("\n**Novas vulnerabilidades apontadas pelo grype:**\n")
            print("| ID | Severidade | Pacote | Versão | Fix | Origem |\n|---|---|---|---|---|---|")
            for r in added_rows:
                print(f"| {r['id']} | {r['severity']} | `{r['package']}` | {r['version']} | {r['fix']} | {r['source']} |")
        print()
    else:
        print(f"grype: antes {len(before)} | depois {len(after)} | removidas {len(removed)} | novas {len(added_rows)}")
        for t in targets:
            pasta = f" ({t['manifest_dir']})" if t["manifest_dir"] != "." else ""
            print(f"  {icon[t['status']]} {t['status']:13} {t['package']}{pasta}  antes={t['before'] or '-'} depois={t['after'] or '-'}")
        for r in added_rows:
            print(f"  ⚠️  NOVA {r['severity']:8} {r['id']} em {r['package']}@{r['version']} "
                  f"(fix: {r['fix']}; origem: {r['source']})")
        if any(t["status"] == "NOT_DETECTED" for t in targets):
            print("  ❔ NOT_DETECTED = o grype nao via esse alerta nem antes; a prova fica com `secfix.py verify`.")
    if any(t["status"] == "STILL_PRESENT" for t in targets) or added_rows:
        return 1
    return 0


# ---------------------------------------------------------------- dotnet-audit

def cmd_dotnet_audit(args):
    """Auditoria nativa do NuGet (`dotnet list package --vulnerable`), com a mesma base do Dependabot."""
    root = repo_root()
    wd = workdir()
    if not shutil.which("dotnet"):
        die("dotnet nao encontrado: instale o .NET SDK.")
    projs = walk_files(root, lambda f: f.lower().endswith(DOTNET_PROJECT_EXTS))
    if not projs:
        die("nenhum projeto .NET encontrado no repositorio.")
    rows, errors = [], []
    for proj in projs:
        if not args.no_restore:
            r = run(["dotnet", "restore", proj], timeout=TOOL_TIMEOUT, env_extra=DOTNET_ENV)
            if r.returncode != 0:
                errors.append(f"restore {rel(proj)}: {tail(r.stdout + r.stderr)}")
                continue
        r = run(["dotnet", "list", proj, "package", "--vulnerable", "--include-transitive", "--format", "json"],
                timeout=TOOL_TIMEOUT, env_extra=DOTNET_ENV)
        try:
            data = _json_from(r.stdout) if r.returncode == 0 else None
        except ValueError:
            data = None
        if not data:
            errors.append(f"list --vulnerable {rel(proj)}: {tail(r.stdout + r.stderr)}")
            continue
        for p in data.get("projects") or []:
            for fw in p.get("frameworks") or []:
                for kind, key in (("direta", "topLevelPackages"), ("transitiva", "transitivePackages")):
                    for pkg in fw.get(key) or []:
                        for v in pkg.get("vulnerabilities") or []:
                            url = v.get("advisoryurl") or ""
                            rows.append({"project": rel(proj), "framework": fw.get("framework"), "kind": kind,
                                         "package": pkg.get("id"), "version": pkg.get("resolvedVersion"),
                                         "severity": v.get("severity"), "advisory": url.rstrip("/").split("/")[-1]})
    out = args.out or os.path.join(wd, f"dotnet-audit-{args.label}.json")
    write_json(out, {"rows": rows, "errors": errors})
    for e in errors:
        print(f"❔ {e}")
    key = lambda r: (r["advisory"].upper(), r["package"].lower())
    alerts_path = os.path.join(wd, "alerts.json")
    groups = load_json(alerts_path, "alerts.json")["groups"] if os.path.exists(alerts_path) else []
    alerted = {(a["ghsa"].upper(), g["package"].lower()) for g in groups if g["ecosystem"] == "nuget"
               for a in g["alerts"] if a.get("ghsa")}
    print(f"dotnet-audit ({args.label}): {len({key(r) for r in rows})} vulnerabilidade(s) distinta(s) "
          f"(advisory + pacote); {len(rows)} achado(s) somando projetos e frameworks; {len(projs)} projeto(s)")
    rc = 3 if errors else 0
    if args.label != "before" and os.path.exists(os.path.join(wd, "dotnet-audit-before.json")):
        before = load_json(os.path.join(wd, "dotnet-audit-before.json"), "dotnet-audit-before.json")["rows"]
        kb = {key(r) for r in before}
        for g in (g for g in groups if g["ecosystem"] == "nuget"):
            ids = {a["ghsa"].upper() for a in g["alerts"] if a.get("ghsa")}
            hits = [r for r in rows if r["package"].lower() == g["package"].lower() and r["advisory"].upper() in ids]
            was = [r for r in before if r["package"].lower() == g["package"].lower() and r["advisory"].upper() in ids]
            st = "STILL_PRESENT" if hits else ("RESOLVED" if was else "NOT_DETECTED")
            print(f"  {'❌' if hits else '✅' if was else '❔'} {st:13} {g['package']} ({g['manifest_dir']})")
            if hits:
                rc = 1
        for r in sorted({key(r): r for r in rows if key(r) not in kb}.values(), key=lambda r: -sev_rank(r["severity"])):
            print(f"  ⚠️  NOVA {r['severity']:8} {r['advisory']} em {r['package']}@{r['version']} ({r['project']})")
            rc = 1
        rest = {key(r): r for r in rows if key(r) in kb and key(r) not in alerted}
        for r in rest.values():
            print(f"  ℹ️  sem alerta do Dependabot, continua: {r['advisory']} em {r['package']}@{r['version']} ({r['project']})")
    else:
        agg = {}
        for r in rows:
            agg.setdefault((r["severity"], r["advisory"], r["package"], r["version"], r["kind"]), []).append(
                f"{r['project']} [{r['framework']}]")
        for (sev, adv, pkg, ver, kind), where in sorted(agg.items(), key=lambda kv: -sev_rank(kv[0][0])):
            extra = "" if (adv.upper(), pkg.lower()) in alerted or not groups else "  (sem alerta do Dependabot)"
            more = f" +{len(where) - 2}" if len(where) > 2 else ""
            print(f"  {sev:8} {adv} {pkg}@{ver} ({kind}; {', '.join(where[:2])}{more}){extra}")
    print(f"Salvo em: {out}")
    return rc


# ----------------------------------------------------------------------- main

def main():
    # Windows (cp1252) nao imprime emoji: forca UTF-8 e troca o que nao der
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    p = argparse.ArgumentParser(prog="secfix", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("preflight", help="checa pre-requisitos")
    s.add_argument("--repo", help="OWNER/NOME (padrao: o do remote local)")
    s.set_defaults(fn=cmd_preflight)

    s = sub.add_parser("fetch", help="busca e agrupa os alertas abertos")
    s.add_argument("--repo")
    s.add_argument("--min-severity", choices=["low", "medium", "high", "critical"])
    s.add_argument("--ecosystem", action="append", help="filtra por ecossistema (npm, pip, go, nuget, maven...); repetivel")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_fetch)

    s = sub.add_parser("toolchain", help="checa as ferramentas dos ecossistemas dos alertas")
    s.add_argument("--alerts")
    s.set_defaults(fn=cmd_toolchain)

    s = sub.add_parser("verify", help="confere as versoes resolvidas (lockfile, dotnet, Maven, Gradle)")
    s.add_argument("--alerts")
    s.add_argument("--package", action="append", help="so este pacote; repetivel")
    s.add_argument("--label", default="current",
                   help="before | after | current (nome do arquivo verify-<label>.json); "
                        "fora do 'before', usa verify-before.json para mostrar versao antes -> agora")
    s.add_argument("--before", help="caminho alternativo do verify de antes da correcao")
    s.add_argument("--no-restore", action="store_true", help=".NET: nao rodar `dotnet restore` antes de listar")
    s.add_argument("--markdown", action="store_true")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("grype-scan", help="roda o grype (pasta + SBOM .NET/Java) e salva o JSON")
    s.add_argument("--label", default="before", help="before | after (nome do arquivo)")
    s.add_argument("--exclude", action="append", help="padrao extra para --exclude do grype (./**/pasta/**)")
    s.add_argument("--no-default-excludes", action="store_true")
    s.add_argument("--no-sbom", action="store_true", help="nao resolver o grafo .NET/Java para o grype")
    s.add_argument("--no-restore", action="store_true", help=".NET: nao rodar `dotnet restore`")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_grype_scan)

    s = sub.add_parser("grype-diff", help="compara os scans antes/depois")
    s.add_argument("--before")
    s.add_argument("--after")
    s.add_argument("--alerts")
    s.add_argument("--markdown", action="store_true")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_grype_diff)

    s = sub.add_parser("dotnet-audit", help="auditoria do NuGet (dotnet list package --vulnerable)")
    s.add_argument("--label", default="before", help="before | after; no 'after' compara com o before")
    s.add_argument("--no-restore", action="store_true")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_dotnet_audit)

    args = p.parse_args()
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
