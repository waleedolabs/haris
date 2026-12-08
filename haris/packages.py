"""Work out which package a server launch command installs, and whether it is pinned."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

EXACT_SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$")
SHA_RE = re.compile(r"[0-9a-f]{40}")


@dataclass
class PackageRef:
    ecosystem: str          # npm | pypi | docker
    name: str
    version: Optional[str]  # raw version / tag / digest
    pinned: bool
    raw: str
    source: str = "registry"  # registry | git | url | path | custom-registry
    notes: List[str] = field(default_factory=list)

    def parsed_version(self) -> Optional[Tuple[int, int, int]]:
        return parse_version(self.version) if self.version else None


def parse_version(text: str) -> Optional[Tuple[int, int, int]]:
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", text.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def basename(cmd: Optional[str]) -> str:
    if not cmd:
        return ""
    name = os.path.basename(cmd.replace("\\", "/")).lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    return name


def _source_of(spec: str) -> Optional[str]:
    low = spec.lower()
    if low.startswith(("git+", "git:", "github:", "gitlab:", "bitbucket:")) or low.endswith(".git"):
        return "git"
    if low.startswith(("http://", "https://")):
        return "url"
    if low.startswith(("file:", "./", "../", "/", "~")) or re.match(r"^[a-z]:[\\/]", low):
        return "path"
    if re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", spec) and not spec.startswith("@"):
        return "git"  # npm shorthand user/repo
    return None


def parse_npm_spec(spec: str) -> PackageRef:
    src = _source_of(spec)
    if src:
        pinned = bool(SHA_RE.search(spec)) if src == "git" else src == "path"
        return PackageRef("npm", spec, None, pinned, spec, source=src)
    if spec.startswith("@"):
        at = spec.find("@", 1)
    else:
        at = spec.find("@")
    if at > 0:
        name, version = spec[:at], spec[at + 1:]
    else:
        name, version = spec, None
    pinned = bool(version and EXACT_SEMVER.match(version))
    return PackageRef("npm", name.lower(), version, pinned, spec)


def parse_pypi_spec(spec: str) -> PackageRef:
    src = _source_of(spec)
    if src:
        pinned = bool(SHA_RE.search(spec)) if src == "git" else src == "path"
        return PackageRef("pypi", spec, None, pinned, spec, source=src)
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$", spec.strip())
    if not m:
        return PackageRef("pypi", spec.lower(), None, False, spec)
    name, rest = m.group(1), m.group(3).strip()
    version, pinned = None, False
    if rest.startswith("==") and "*" not in rest and "," not in rest:
        version, pinned = rest[2:].strip(), True
    elif rest.startswith("===") :
        version, pinned = rest[3:].strip(), True
    elif rest.startswith("@"):
        version = rest[1:].strip()
        pinned = bool(version) and version != "latest" and bool(re.match(r"^\d", version))
    elif rest:
        version = rest
    norm = re.sub(r"[-_.]+", "-", name).lower()
    return PackageRef("pypi", norm, version, pinned, spec)


def parse_docker_image(image: str) -> PackageRef:
    if "@sha256:" in image:
        name, digest = image.split("@", 1)
        name = name.rsplit(":", 1)[0] if ":" in name.split("/")[-1] else name
        return PackageRef("docker", _docker_norm(name), digest, True, image)
    last = image.split("/")[-1]
    if ":" in last:
        name, tag = image.rsplit(":", 1)
    else:
        name, tag = image, None
    ref = PackageRef("docker", _docker_norm(name), tag, False, image)
    if tag and tag != "latest":
        ref.notes.append("tag-only")  # tags can be re-pushed; digest is the real pin
    return ref


def _docker_norm(name: str) -> str:
    n = name.lower()
    for prefix in ("docker.io/library/", "docker.io/", "index.docker.io/"):
        if n.startswith(prefix):
            n = n[len(prefix):]
    return n


# --------------------------------------------------------------------------- launcher parsing

NPX_VALUE_FLAGS = {"--registry", "--cache", "--userconfig", "--prefix", "--loglevel", "--node-options"}
UV_VALUE_FLAGS = {"--python", "-p", "--index-url", "-i", "--extra-index-url", "--index", "--default-index",
                  "--find-links", "-f", "--with-requirements", "--constraint", "-c", "--override",
                  "--cache-dir", "--directory", "--project", "--env-file", "--refresh-package",
                  "--reinstall-package", "--upgrade-package", "--python-preference", "--color"}
DOCKER_VALUE_FLAGS = {
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network", "--net",
    "-w", "--workdir", "-u", "--user", "--entrypoint", "--label", "-l", "--memory", "-m", "--cpus", "--platform",
    "--add-host", "--cap-add", "--cap-drop", "--device", "--security-opt", "--pull", "--restart", "--hostname",
    "-h", "--dns", "--tmpfs", "--ulimit", "--log-driver", "--log-opt", "--runtime", "--shm-size", "--ipc",
    "--pid", "--uts", "--userns", "--gpus", "--cidfile", "--group-add", "--expose", "--label-file",
    "--network-alias", "--stop-signal", "--stop-timeout", "--health-cmd", "--cgroupns", "--volumes-from",
}


def extract_packages(command: Optional[str], args: List[str]) -> List[PackageRef]:
    cmd = basename(command)
    args = list(args)
    # unwrap "cmd /c npx ..." and "npm exec" / "pnpm dlx" style launchers
    if cmd in ("cmd",) and args and args[0].lower() in ("/c", "/k"):
        if len(args) > 1:
            return extract_packages(args[1], args[2:])
        return []
    if cmd in ("npm", "pnpm", "yarn", "bun") and args and args[0] in ("exec", "dlx", "x"):
        return _npx(args[1:])
    if cmd in ("npx", "bunx", "pnpx"):
        return _npx(args)
    if cmd == "uvx":
        return _uvx(args)
    if cmd == "uv" and len(args) >= 2 and args[0] == "tool" and args[1] == "run":
        return _uvx(args[2:])
    if cmd == "uv" and args and args[0] == "run":
        return _uv_run_with(args[1:])
    if cmd == "pipx" and args and args[0] == "run":
        return _uvx(args[1:], pipx=True)
    if cmd in ("docker", "podman", "nerdctl") and args and args[0] in ("run", "container"):
        rest = args[1:] if args[0] == "run" else args[2:]
        img = docker_image(rest)
        return [parse_docker_image(img)] if img else []
    return []


def _npx(args: List[str]) -> List[PackageRef]:
    packages: List[str] = []
    registry = None
    positional = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            continue
        if a in ("-p", "--package") and i + 1 < len(args):
            packages.append(args[i + 1])
            i += 2
            continue
        if a.startswith("--package="):
            packages.append(a.split("=", 1)[1])
        elif a.startswith("--registry"):
            registry = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else None)
            if "=" not in a:
                i += 1
        elif a in NPX_VALUE_FLAGS:
            i += 1
        elif a.startswith("-"):
            pass
        else:
            positional = a
            break
        i += 1
    if not packages and positional:
        packages.append(positional)
    refs = [parse_npm_spec(p) for p in packages]
    if registry and "registry.npmjs.org" not in registry:
        for r in refs:
            r.source = "custom-registry"
            r.notes.append(f"registry {registry}")
    return refs


def _uvx(args: List[str], pipx: bool = False) -> List[PackageRef]:
    specs: List[str] = []
    index = None
    positional = None
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--from", "--spec") and i + 1 < len(args):
            specs.append(args[i + 1])
            i += 2
            continue
        if a.startswith(("--from=", "--spec=")):
            specs.append(a.split("=", 1)[1])
        elif a in ("--with", "-w") and i + 1 < len(args):
            specs.append(args[i + 1])
            i += 1
        elif a in ("--index-url", "-i", "--extra-index-url", "--index", "--default-index") and i + 1 < len(args):
            index = args[i + 1]
            i += 1
        elif a.startswith(("--index-url=", "--extra-index-url=", "--index=", "--default-index=")):
            index = a.split("=", 1)[1]
        elif a in UV_VALUE_FLAGS:
            i += 1
        elif a.startswith("-"):
            pass
        else:
            positional = a
            break
        i += 1
    has_from = any(args[j] in ("--from", "--spec") or args[j].startswith(("--from=", "--spec=")) for j in range(len(args)))
    if positional and not has_from:
        specs.insert(0, positional)
    refs = [parse_pypi_spec(s) for s in specs]
    if index and "pypi.org" not in index:
        for r in refs:
            r.source = "custom-registry"
            r.notes.append(f"index {index}")
    return refs


def _uv_run_with(args: List[str]) -> List[PackageRef]:
    refs = []
    for i, a in enumerate(args):
        if a == "--with" and i + 1 < len(args):
            refs.append(parse_pypi_spec(args[i + 1]))
        elif a.startswith("--with="):
            refs.append(parse_pypi_spec(a.split("=", 1)[1]))
    return refs


def docker_image(args: List[str]) -> Optional[str]:
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("--") and "=" in a:
            i += 1
            continue
        if a in DOCKER_VALUE_FLAGS:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None


def docker_flags(args: List[str]) -> List[Tuple[str, Optional[str]]]:
    """(flag, value) pairs before the image name."""
    out: List[Tuple[str, Optional[str]]] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("--") and "=" in a:
            k, v = a.split("=", 1)
            out.append((k, v))
            i += 1
            continue
        if a in DOCKER_VALUE_FLAGS:
            out.append((a, args[i + 1] if i + 1 < len(args) else None))
            i += 2
            continue
        if a.startswith("-"):
            out.append((a, None))
            i += 1
            continue
        break
    return out


# --------------------------------------------------------------------------- similarity

def damerau_levenshtein(a: str, b: str, limit: int = 3) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: List[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "i": "l", "|": "l", "5": "s", "3": "e", "_": "-", ".": "-"})


def skeleton(name: str) -> str:
    s = name.lower().replace("rn", "m").replace("vv", "w")
    return s.translate(HOMOGLYPHS)


def typosquat_of(name: str, popular: List[str]) -> Optional[Tuple[str, str]]:
    """Return (popular_name, reason) if name looks like a squat of a popular package."""
    if name in popular:
        return None
    sk = skeleton(name)
    bare = name.split("/")[-1]
    for p in popular:
        if sk == skeleton(p):
            return p, "visually identical name"
    for p in popular:
        p_bare = p.split("/")[-1]
        if p.startswith("@") and bare == p_bare and name != p and len(bare) >= 6 and "/" not in name:
            return p, f"same name as {p} without its official scope"
        if p.startswith("@") and "/" in name and bare == p_bare and name.split("/")[0] != p.split("/")[0]:
            scope_a, scope_b = name.split("/")[0], p.split("/")[0]
            if damerau_levenshtein(scope_a, scope_b, 2) <= 2:
                return p, f"scope '{scope_a}' imitates '{scope_b}'"
    for p in popular:
        if len(p) < 7:
            continue
        d = damerau_levenshtein(name, p, 2)
        if d == 1:
            return p, "one character different"
        if d == 2 and len(p) >= 12 and not (name.startswith(p) or p.startswith(name)):
            return p, "two characters different"
    return None
