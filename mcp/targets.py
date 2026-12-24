"""Input policy shared by the read-only MCP tools and GitHub Action."""
import os
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

HUBS = {"hf.co", "huggingface.co", "www.huggingface.co"}
WEIGHTS = (".gguf", ".safetensors", ".onnx", ".pt", ".pth", ".bin", ".ckpt",
           ".pkl", ".pickle", ".keras", ".npz", ".npy")
IDENTIFIER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")


def scanner_env():
    allowed = {"https_proxy", "all_proxy", "no_proxy", "curl_ca_bundle", "ssl_cert_file", "ssl_cert_dir",
               "lang", "lc_all", "tmpdir"}
    return {"PATH": "/usr/bin:/bin", **{k: v for k, v in os.environ.items() if k.lower() in allowed}}


def token(value):
    return bool(IDENTIFIER.fullmatch(value)) and ".." not in value


def input_text(value):
    if (not isinstance(value, str) or not value or len(value) > 4096 or
            value.strip() != value or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ValueError("Expected one nonempty path or URL without control characters")
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise ValueError("Expected valid UTF-8") from None
    return value


def model_url(value):
    """Allow only public model page shapes, never arbitrary direct URLs."""
    value = input_text(value)
    bad = ValueError("Use a public HTTPS Hugging Face or Ollama model link without credentials, query or fragment")
    if "\\" in value or "?" in value or "#" in value or any(c.isspace() for c in value):
        raise bad
    try:
        u = urlsplit(value)
    except ValueError:
        raise bad from None
    if u.scheme != "https" or not u.path.startswith("/") or "//" in u.path:
        raise bad
    host = u.netloc.lower()
    parts = u.path.removeprefix("/").removesuffix("/").split("/")
    if host == "ollama.com":
        if len(parts) != 2 or not token(parts[0]):
            raise bad
        pair = parts[1].split(":")
        if len(pair) > 2 or not all(map(token, pair)):
            raise bad
        return "https://ollama.com" + u.path
    if host not in HUBS:
        raise bad
    n = 1 if len(parts) == 1 or (len(parts) >= 3 and parts[1] in {"blob", "tree", "resolve"}) else 2
    repo = parts[:n]
    if len(parts) == n and "@" in repo[-1]:
        name, _, revision = repo[-1].partition("@")
        if not token(revision):
            raise bad
        repo[-1] = name
    if not all(map(token, repo)) or repo[0].lower() in {"api", "spaces", "datasets"}:
        raise bad
    if len(parts) > n:
        rest = parts[n:]
        if len(rest) < 2 or rest[0] not in {"tree", "blob", "resolve"} or not token(rest[1]):
            raise bad
        if rest[0] != "tree" and (len(rest) < 3 or not rest[-1].lower().endswith(WEIGHTS)):
            raise bad
        for encoded in rest[2:]:
            segment = unquote(encoded, errors="strict")
            if (not segment or segment in (".", "..") or any(c in segment for c in "/\\:%?#") or
                    any(ord(c) < 32 or ord(c) == 127 for c in segment)):
                raise bad
    return "https://huggingface.co" + u.path


def local_path(value, root):
    if root is None:
        raise ValueError("Local scanning requires an explicit --root")
    value = input_text(value)
    if "://" in value or value.startswith("//") or "\\" in value:
        raise ValueError("Expected a path inside the configured root")
    path = root / value
    if ".." in path.parts or not path.is_relative_to(root):
        raise ValueError("Path must stay inside the configured root")
    current = root
    for part in path.relative_to(root).parts:
        current /= part
        if current.is_symlink():
            raise ValueError("Symlinks are not allowed")
    if not (current.is_dir() or current.is_file()) or not current.resolve(strict=True).is_relative_to(root):
        raise ValueError("Expected a regular file or directory inside the configured root")
    return current
