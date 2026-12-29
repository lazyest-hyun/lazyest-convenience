"""Run from the repository root with python3 -I .github/check_public.py."""
import json
import os
import posixpath
import re
import subprocess
import base64
import tempfile
import hashlib
from pathlib import Path
from urllib.parse import unquote, urlsplit

FILES = {
    ".github/SECURITY.md", ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/ISSUE_TEMPLATE/bug.yml", ".github/ISSUE_TEMPLATE/idea.yml",
    ".github/ISSUE_TEMPLATE/config.yml", ".github/workflows/public-files.yml",
    ".github/check_public.py",
    "release-v1.json", "plugin-convenience-1.1.0.json",
}
PRIVATE = re.compile(
    r"/(?:Users|home)/[^\s/]+/|file:[/]{2}|-----BEGIN [\w ]*PRIVATE KEY-----"
    r"|(?:gh[pousr]_|github_pat_|sk-)[\w-]{20,}|Bearer\s+[\w.-]{16,}"
    r"|(?<![\w.+-])[\w.+-]{1,64}@(?!users\.noreply\.github\.com\b)[\w.-]+\.[a-z]{2,}\b", re.I)
PAGES = re.compile(r"/lazyest-hyun/lazyest-(?:apps-releases|keyboard-plugin|going-out|convenience)"
                   r"(?:/(?:security/advisories/new|issues(?:/new(?:/choose)?)?|releases"
                   r"(?:/(?:latest|tag/[\w.-]+|download/[\w.-]+/[\w.-]+))?))?/?")

def check(ok, message):
    if not ok:
        raise SystemExit(message)

def allowed(name):
    return name in FILES or name == "README.md"

def privacy(data):
    check(not PRIVATE.search(data) and "\0" not in data, "Possible private data. Review files and commit messages.")

def git(*args):
    return subprocess.check_output(["git", *args])

def history(base):
    # Also check files added and removed again within the same PR or push.
    check(re.fullmatch("[0-9a-f]{40}", base), "Unexpected base revision")
    span = "HEAD" if base == "0"*40 else base + "..HEAD"
    privacy(git("log", "--format=%B", span).decode())
    seen = set()
    for rev in git("rev-list", span).decode().splitlines():
        for entry in git("ls-tree", "-rz", rev).split(b"\0")[:-1]:
            header, raw = entry.split(b"\t", 1)
            mode, _, oid = header.split()
            name = raw.decode()
            check(mode == b"100644" and allowed(name), "Non-public file or mode in " + rev[:10])
            if (oid, name) not in seen:
                seen.add((oid, name))
                validate(name, git("cat-file", "blob", oid.decode()))

def unique(items):
    result = dict(items)
    check(len(result) == len(items), "Duplicate JSON key")
    return result

def parse(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: check(False, "Invalid JSON number"))

def validate(name, data):
    check(len(data) <= 1 << 20, "File too large: " + name)

    text = data.decode("utf-8")
    privacy(text)
    if name.endswith(".json"):
        return parse(text)
    return text

def links(name, text):
    # Validate local links without making any external request.
    refs = re.findall(r"(!?)\[[^\]]*\]\(([^)]*)\)", text)
    refs += [("", url) for url in re.findall(r"^\s+url: (\S+)$", text, re.M)]
    for image, href in refs:
        check(href, "Empty link in " + name)
        url = urlsplit(href)
        if url.scheme or url.netloc:
            check(not image and url.scheme == "https" and url.netloc == "github.com"
                  and not url.query and PAGES.fullmatch(url.path), "Check public GitHub URL in " + name)
            continue
        path = Path(posixpath.normpath(Path(name).parent / unquote(url.path))) if url.path else Path(name)
        check(str(path) in files and (not image or path.suffix == ".png"), "Broken local link in " + name)
        if url.fragment:
            check(path.suffix == ".md", "Expected a Markdown anchor in " + name)
            headings = re.findall(r"^#+ (.+)$", files[str(path)], re.M)
            check(unquote(url.fragment) in [re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings],
                  "Unknown heading in " + name)

def signed(name):
    envelope = files[name]
    check(set(envelope) == {"payload", "signature"}, "Invalid envelope: " + name)
    payload = base64.b64decode(envelope["payload"], validate=True)
    signature = base64.b64decode(envelope["signature"], validate=True)
    with tempfile.TemporaryDirectory() as temp:
        key, sig = Path(temp)/"public.pem", Path(temp)/"signature.der"
        key.write_text("""-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEPq1tOtFY0Tt096IdPuZKCb/HiO6Y
IvbnPTyPZ8/v1B9AF9BNya6MWO2p7M3IkVR81YN+fjpz3Z3GeVaiCsERWQ==
-----END PUBLIC KEY-----
""")
        sig.write_bytes(signature)
        result = subprocess.run(["openssl", "dgst", "-sha256", "-verify", key, "-signature", sig],
                                input=payload, stdout=subprocess.DEVNULL)
    check(result.returncode == 0, "Invalid signature: " + name)
    privacy(payload.decode())
    return parse(payload)


base = os.getenv("BASE_SHA")
if base:
    history(base)
files = {}
for path in Path(".").rglob("*"):
    if path.parts[0] == ".git":
        continue
    check(not path.is_symlink(), "Symlinks are not public files")
    if path.is_dir():
        continue
    name = str(path)
    check(allowed(name) and path.is_file() and not path.stat().st_mode & 0o111, "Unexpected file or mode")
    files[name] = validate(name, path.read_bytes())
check(FILES <= files.keys(), "Missing public files: " + ", ".join(sorted(FILES - files.keys())))
for name, data in files.items():
    if name.endswith((".md", ".yml")):
        links(name, data)
release = signed("release-v1.json")
source, package = release["source"], release["package"]
check(release["schemaVersion"] == 1 and release["hostAPI"] == 1 and source["owner"] == "lazyest-hyun"
      and source["repository"] == "lazyest-convenience" and package["id"] == "convenience", "Wrong release identity")
current = package["releases"][-1]
name = current["payload"]
check(source["tag"] == "v" + current["version"] and name == "plugin-convenience-" + current["version"] + ".json"
      and name in files, "Incorrect release version or payload")
asset, data, info = source["assets"][name], Path(name).read_bytes(), files[name]
check(len(data) == asset["bytes"] == current["bytes"]
      and hashlib.sha256(data).hexdigest() == asset["sha256"] == current["sha256"], "Release metadata mismatch")
check(info["id"] == package["id"] and info["version"] == current["version"] and info["kind"] == "host-feature-pack"
      and info["featureIDs"] == package["featureIDs"] and info["permissions"] == package["permissions"]
      and info["hostAPI"] == release["hostAPI"], "Unexpected feature pack")

print("Verified", len(files), "public files")
