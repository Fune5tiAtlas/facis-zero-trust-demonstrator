"""What the repository's YAML and the zone's Helm releases say about images, for check.sh. One JSON
object per line unless said otherwise.

  python3 yaml-images.py pins VALUES_FILE...
    {"chart", "name", "digest"} for every image a chart's values.yaml pins by digest: a mapping
    with a string "repository" and a "sha256:" digest. chart is the values file's directory, name
    the repository's last part. check.sh takes a demonstrator image that is no image of the release
    (a mirror, such as the TSA's nats and tsa-policy) only at a digest its own chart pins here.

  python3 yaml-images.py digests ROOT FILE...
    {"digest", "file"} for every sha256 digest the files hold outside comments, whatever form the
    pin takes (a reference, a repository and digest, a tag@digest). A FILE is read under ROOT
    unless absolute; file is the path from ROOT.
    check.sh takes an image that is not the demonstrator's only at a digest pinned here.

  python3 yaml-images.py image-defaults VALUES_FILE MARKER
    One JSON document, a values file: the chart's own image repositories at the paths its
    values.yaml gives them (a "repository" holding a "/" in a mapping with a "digest" or a "tag", a
    string "image" holding a "/"), and the "sha256:" digest beside such a repository, through
    mappings only (Helm replaces a list whole). Given after a release's own values, it puts back the
    chart's image names, and the digests the chart pins; the release's digest stays where the chart
    pins none beside the repository (a string "image" is the chart's whole reference). Each
    repository and image is given behind MARKER (check.sh: a host under .invalid, random for each
    run, so that no release's values can hold it), so that the render tells a container whose image
    the chart names (its image starts with MARKER) from one whose image the release's values give.

  python3 yaml-images.py zone UMBRELLA_VALUES ZONE_FILE
    One JSON object: {"planes": [...], "proxyImages": {namespace: image}}, the plane namespaces the
    umbrella labels on that zone (planes.management, planes.data, planes.extra, the zone file over
    the umbrella's defaults) and the proxy image each namespace of mesh.namespaceProxyImages takes.

  python3 yaml-images.py istio ISTIOD_VALUES
    One JSON object: {"proxy": image, "proxyInit": image}, the injected images istiod's values pin
    (global.proxy.image, global.proxy_init.image).

  python3 yaml-images.py manifest RELEASE NAMESPACE < manifest
    {"release", "releaseNamespace", "namespace", "kind", "workload", "container", "role", "image"}
    for every container and init container of the workloads (Deployment, StatefulSet, DaemonSet of
    apps/v1, Job, CronJob of batch/v1, Pod of v1: the kinds check.sh reads from the API, of those
    groups; a kind of the same name in another API group is not one of them) in the manifest `helm
    get manifest`, `helm get hooks` or `helm template` prints; releaseNamespace is NAMESPACE, namespace the object's own, else the release's; role is
    main (a container), sidecar (an init container with restartPolicy Always) or init.

  python3 yaml-images.py value VALUES_FILE KEY...
    One line: the string at that path of keys, else nothing (a values file may hold secrets: only
    that string is printed).

  python3 yaml-images.py installer-words FILE...
    One word per line (sorted, once each): the words ([A-Za-z_][A-Za-z0-9_]*) the installers' code
    uses, read without running it. A shell script (.sh, or a shebang naming a shell) is read as the
    bash that runs check.sh parses it (`bash --pretty-print`, which prints the commands without the
    comments and runs none of them); a command whose first word is `:`, `true` or `false` does
    nothing with its arguments but its ${NAME:=word} assignments, and its here-documents are not
    read either; nor are comment lines in a here-document or in a string over several lines (a
    script given to python3 -c). A Python file is read through its syntax tree, without comments,
    and an expression statement that is only a name, an attribute or a constant is left out. Any other file: its lines without comments (from a # at the start of a
    line or after a space). A file that does not parse fails the run.
"""
import ast, json, os, re, subprocess, sys
import yaml

# The workload kinds, each with the one API version check.sh reads it in.
WORKLOADS = {"Deployment": "apps/v1", "StatefulSet": "apps/v1", "DaemonSet": "apps/v1",
             "Job": "batch/v1", "CronJob": "batch/v1", "Pod": "v1"}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
COMMENT = re.compile(r"(^|\s)#.*$")


def pins(node, chart):
    if isinstance(node, dict):
        repository, digest = node.get("repository"), node.get("digest")
        if isinstance(repository, str) and repository and isinstance(digest, str) and digest.startswith("sha256:"):
            yield {"chart": chart, "name": repository.rstrip("/").split("/")[-1], "digest": digest}
        for v in node.values():
            yield from pins(v, chart)
    elif isinstance(node, list):
        for v in node:
            yield from pins(v, chart)


def digests(root, path):
    """Every sha256 digest a file holds outside a comment (from a # at the start of a line or after a
    space): pins are written as references, as repository and digest, or as tag@digest."""
    full = path if os.path.isabs(path) else os.path.join(root, path)
    with open(full, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    rel = os.path.relpath(full, root)
    for line in lines:
        for m in DIGEST.finditer(COMMENT.sub("", line)):
            yield {"digest": m.group(0), "file": rel}


def image_defaults(node, marker):
    """The image repositories of a values tree, through mappings only; None when there are none. A
    "repository" counts in a mapping that also has a "digest" or a "tag" (a policy bundle's
    repository, with a "ref", does not)."""
    if not isinstance(node, dict):
        return None
    out = {}
    for k, v in node.items():
        if (k == "repository" and isinstance(v, str) and "/" in v and "://" not in v
                and ("digest" in node or "tag" in node)):
            out[k] = marker + v
            digest = node.get("digest")
            if isinstance(digest, str) and DIGEST.fullmatch(digest):
                out["digest"] = digest
        elif k == "image" and isinstance(v, str) and "/" in v and "://" not in v:
            out[k] = marker + v
        else:
            sub = image_defaults(v, marker)
            if sub:
                out[k] = sub
    return out or None


def get(doc, *keys):
    for k in keys:
        if not isinstance(doc, dict):
            return None
        doc = doc.get(k)
    return doc


def zone(umbrella, zone_file):
    planes = []
    for plane in ("management", "data"):
        ns = get(zone_file, "planes", plane, "namespace") or get(umbrella, "planes", plane, "namespace")
        if ns:
            planes.append(ns)
    extra = get(zone_file, "planes", "extra")
    if extra is None:
        extra = get(umbrella, "planes", "extra")
    planes += [e["name"] for e in extra or [] if isinstance(e, dict) and e.get("name")]
    proxies = get(zone_file, "mesh", "namespaceProxyImages") or {}
    return {"planes": sorted(set(planes)), "proxyImages": {k: v for k, v in proxies.items() if isinstance(v, str)}}


def manifest(release, namespace, stream):
    for doc in yaml.safe_load_all(stream):
        if not isinstance(doc, dict) or not isinstance(doc.get("kind"), str) \
                or WORKLOADS.get(doc["kind"]) != doc.get("apiVersion"):
            continue
        meta = doc.get("metadata") or {}
        spec = doc.get("spec") or {}
        if doc["kind"] == "CronJob":
            spec = (spec.get("jobTemplate") or {}).get("spec") or {}
        if doc["kind"] != "Pod":
            spec = ((spec.get("template") or {}).get("spec")) or {}
        roles = [("sidecar" if isinstance(c, dict) and c.get("restartPolicy") == "Always" else "init", c)
                 for c in spec.get("initContainers") or []] + [("main", c) for c in spec.get("containers") or []]
        for role, c in roles:
            if not isinstance(c, dict):
                continue
            yield {"release": release, "releaseNamespace": namespace, "namespace": meta.get("namespace") or namespace,
                   "kind": doc["kind"], "workload": meta.get("name", ""), "container": c.get("name", ""),
                   "role": role, "image": c.get("image") or ""}


WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# The commands that do nothing with their arguments, but the assignments of ${NAME:=word} and
# ${NAME=word} (ASSIGN), which they do make.
NOOP = {":", "true", "false"}
ASSIGN = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?=[^}]*\}")
# The shell's reserved words, which come before a command's first word.
RESERVED = {"!", "{", "}", "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "in",
            "case", "esac", "select", "function", "time", "coproc", "[[", "]]"}
DELIMITER_END = set(" \t\n;&|()<>")


class ShellWords:
    """The words of a pretty-printed shell script's commands. Frames: code (the script, or a command
    substitution, each with the command being read), single and double quotes, and arithmetic
    ($((...)), ((...)), where << is a shift). A command ends at ; & | ( ) or a newline in code; one
    whose first word is a no-op adds only its assignments. A here-document opened in a command
    (outside quotes and arithmetic) is read from the next newline in code up to its delimiter,
    without its comment lines, and not at all for a no-op command. In a quoted string that goes on
    over lines, a line whose first character but blanks is # is left out (a script in a string,
    such as python3 -c '...')."""

    def __init__(self, text, path):
        self.text, self.path, self.words, self.pending = text, path, [], []
        self.stack = [{"kind": "code", "buf": [], "depth": 0, "sub": False}]

    def code(self):
        return next(f for f in reversed(self.stack) if f["kind"] == "code")

    def add(self, chars):
        self.code()["buf"].append(chars)

    def first_word(self, frame):
        tokens = "".join(frame["buf"]).split()
        while tokens and tokens[0] in RESERVED:
            tokens.pop(0)
        return tokens[0].strip("'\"") if tokens else ""

    def flush(self, frame):
        text = "".join(frame["buf"])
        frame["buf"] = []
        if self.first_word({"buf": [text]}) in NOOP:
            self.words += [w for m in ASSIGN.finditer(text) for w in WORD.findall(m.group(0))]
        else:
            self.words += WORD.findall(text)

    def skip_comment_lines(self, i):
        """From the start of a line in a string: past the lines that are comments."""
        while i < len(self.text):
            end = self.text.find("\n", i)
            end = len(self.text) if end < 0 else end
            if not self.text[i:end].lstrip().startswith("#"):
                break
            i = end + 1
        return i

    def heredoc(self, i):
        """At << in code: the operator and its delimiter, registered; the index after them."""
        frame = self.code()
        j = i + 2
        dash = j < len(self.text) and self.text[j] == "-"
        j += 1 if dash else 0
        while j < len(self.text) and self.text[j] in " \t":
            j += 1
        delimiter = []
        while j < len(self.text) and self.text[j] not in DELIMITER_END:
            c = self.text[j]
            if c in "'\"":
                end = self.text.find(c, j + 1)
                if end < 0:
                    sys.exit("%s: a here-document's delimiter is not closed" % self.path)
                delimiter.append(self.text[j + 1:end])
                j = end + 1
            elif c == "\\":
                delimiter.append(self.text[j + 1:j + 2])
                j += 2
            else:
                delimiter.append(c)
                j += 1
        if not delimiter:
            sys.exit("%s: a here-document without a delimiter" % self.path)
        self.pending.append(("".join(delimiter), dash, self.first_word(frame) in NOOP))
        return j

    def bodies(self, i):
        """At the start of the line after a newline in code: the pending here-documents' bodies."""
        for delimiter, dash, noop in self.pending:
            while True:
                if i >= len(self.text):
                    sys.exit("%s: a here-document is not closed by %s" % (self.path, delimiter))
                end = self.text.find("\n", i)
                end = len(self.text) if end < 0 else end
                line = self.text[i:end]
                i = end + 1
                if (line.lstrip("\t") if dash else line) == delimiter:
                    break
                if not noop and not line.lstrip().startswith("#"):
                    self.words += WORD.findall(line)
        self.pending = []
        return i

    def run(self):
        t, i = self.text, 0
        while i < len(t):
            frame, c, two = self.stack[-1], t[i], t[i:i + 2]
            kind = frame["kind"]
            if kind == "sq":
                if c == "\\" and frame["ansi"]:
                    self.add(t[i:i + 2]); i += 2; continue
                if c == "'":
                    self.stack.pop()
                self.add(c); i += 1
                if c == "\n":
                    i = self.skip_comment_lines(i)
                continue
            if kind == "dq":
                if c == "\\":
                    self.add(t[i:i + 2]); i += 2; continue
                if c == '"':
                    self.stack.pop(); self.add(c); i += 1; continue
                if t.startswith("$((", i):
                    self.stack.append({"kind": "arith", "depth": 0}); self.add("$(("); i += 3; continue
                if two == "$(":
                    self.stack.append({"kind": "code", "buf": [], "depth": 0, "sub": True}); i += 2; continue
                self.add(c); i += 1
                if c == "\n":
                    i = self.skip_comment_lines(i)
                continue
            if kind == "arith":
                if c == "(":
                    frame["depth"] += 1
                elif c == ")":
                    if frame["depth"] == 0 and t[i + 1:i + 2] == ")":
                        self.stack.pop(); self.add("))"); i += 2; continue
                    frame["depth"] -= 1
                self.add(c); i += 1
                continue
            # code
            if c == "\\":
                self.add(t[i:i + 2]); i += 2; continue
            if c == "'":
                self.stack.append({"kind": "sq", "ansi": i > 0 and t[i - 1] == "$"}); self.add(c); i += 1; continue
            if c == '"':
                self.stack.append({"kind": "dq"}); self.add(c); i += 1; continue
            if t.startswith("$((", i) or (two == "((" and not "".join(frame["buf"]).strip()):
                n = 3 if c == "$" else 2
                self.stack.append({"kind": "arith", "depth": 0}); self.add(t[i:i + n]); i += n; continue
            if two == "$(":
                self.stack.append({"kind": "code", "buf": [], "depth": 0, "sub": True}); i += 2; continue
            if two == "<<" and t[i + 2:i + 3] != "<" and (i == 0 or t[i - 1] != "<"):
                i = self.heredoc(i); continue
            if c == "(":
                self.flush(frame)
                if frame["sub"]:
                    frame["depth"] += 1
                i += 1; continue
            if c == ")":
                self.flush(frame)
                if frame["sub"] and frame["depth"] == 0:
                    self.stack.pop()
                elif frame["sub"]:
                    frame["depth"] -= 1
                i += 1; continue
            if c in ";&|":
                self.flush(frame); i += 1; continue
            if c == "\n":
                self.flush(frame); i += 1
                if self.pending:
                    i = self.bodies(i)
                continue
            self.add(c); i += 1
        if len(self.stack) != 1 or self.pending:
            sys.exit("%s: a quoted string, a command substitution or a here-document is not closed" % self.path)
        self.flush(self.stack[0])
        return self.words


def shell_words(path):
    """The words of a shell script as bash parses it (--pretty-print: no comments, nothing run; the
    files $BASH_ENV and $ENV name, which bash would read first, left unset), no-op commands left out."""
    bash = os.environ.get("CHECK_BASH") or "bash"
    env = {k: v for k, v in os.environ.items() if k not in ("BASH_ENV", "ENV")}
    done = subprocess.run([bash, "--pretty-print", path], capture_output=True, text=True, env=env)
    if done.returncode != 0:
        sys.exit("%s does not parse as bash: %s" % (path, (done.stderr.strip().splitlines() or ["?"])[-1]))
    return ShellWords(done.stdout, path).run()


def python_words(path):
    """The words of a Python file's code: names, attributes and strings, comments gone, statements
    that are only a name or a constant left out."""
    with open(path, encoding="utf-8") as f:
        try:
            tree = ast.parse(f.read(), path)
        except SyntaxError as e:
            sys.exit("%s does not parse as Python: %s" % (path, e))
    words = []

    def visit(node):
        if isinstance(node, ast.Expr) and isinstance(node.value, (ast.Constant, ast.Name, ast.Attribute)):
            return
        if isinstance(node, ast.Name):
            words.append(node.id)
        elif isinstance(node, ast.Attribute):
            words.append(node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            words.extend(WORD.findall(node.value))
        elif isinstance(node, ast.arg):
            words.append(node.arg)
        elif isinstance(node, ast.keyword) and node.arg:
            words.append(node.arg)
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(tree)
    return words


def installer_words(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        first = f.readline()
    shebang = first.startswith("#!")
    if path.endswith(".sh") or (shebang and re.search(r"\b(ba|z|k|da)?sh\b", first)):
        return shell_words(path)
    if path.endswith(".py") or (shebang and "python" in first):
        return python_words(path)
    with open(path, encoding="utf-8", errors="replace") as f:
        return [w for line in f for w in WORD.findall(COMMENT.sub("", line))]


def load(path):
    with open(path) as f:
        return yaml.safe_load(f)


def main(argv):
    mode, args = (argv[0], argv[1:]) if argv else ("", [])
    if mode == "pins" and args:
        for path in args:
            for p in pins(load(path), os.path.basename(os.path.dirname(path))):
                print(json.dumps(p, sort_keys=True))
    elif mode == "digests" and len(args) >= 2:
        for path in args[1:]:
            for d in digests(args[0], path):
                print(json.dumps(d, sort_keys=True))
    elif mode == "image-defaults" and len(args) == 2:
        print(json.dumps(image_defaults(load(args[0]), args[1]) or {}, sort_keys=True))
    elif mode == "zone" and len(args) == 2:
        print(json.dumps(zone(load(args[0]) or {}, load(args[1]) or {}), sort_keys=True))
    elif mode == "istio" and len(args) == 1:
        doc = load(args[0]) or {}
        print(json.dumps({"proxy": get(doc, "global", "proxy", "image") or "",
                          "proxyInit": get(doc, "global", "proxy_init", "image") or ""}, sort_keys=True))
    elif mode == "value" and len(args) >= 2:
        v = get(load(args[0]), *args[1:])
        if isinstance(v, str):
            print(v)
    elif mode == "installer-words" and args:
        for w in sorted({w for path in args for w in installer_words(path)}):
            print(w)
    elif mode == "manifest" and len(args) == 2:
        for d in manifest(args[0], args[1], sys.stdin):
            print(json.dumps(d, sort_keys=True))
    else:
        sys.exit("usage: yaml-images.py pins VALUES_FILE... | digests ROOT FILE... | image-defaults VALUES_FILE MARKER"
                 " | zone UMBRELLA_VALUES ZONE_FILE | istio ISTIOD_VALUES | value VALUES_FILE KEY..."
                 " | manifest RELEASE NAMESPACE < manifest | installer-words FILE...")


if __name__ == "__main__":
    main(sys.argv[1:])
