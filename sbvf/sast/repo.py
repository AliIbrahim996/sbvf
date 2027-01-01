"""Remote repository acquisition for the static analyzer.

The SAST entry points (dashboard and ``sbvf.scan_code``) accept either a local
folder or the URL of a *remote repository*. Remote repositories are restricted to
the three public code hosts below (plus any self-hosted hosts an operator adds
via ``SBVF_EXTRA_GIT_HOSTS`` -- e.g. an internal GitLab), fetched with a shallow
``git clone`` into a temporary folder, scanned, and deleted afterwards.

Safety measures applied to every clone:

* only ``https://`` URLs on ``github.com``, ``gitlab.com``, ``bitbucket.org``
  or a host listed in ``SBVF_EXTRA_GIT_HOSTS`` (an optional ``www.`` prefix is
  tolerated);
* no credentials, ports, query strings or SSH/``file://``/``ext::`` transports;
* web-UI URLs (``.../tree/main``, ``.../-/blob/...``, ``.../src/...``) are
  normalised to the repository's clone URL, and every path segment is validated;
* ``git`` runs non-interactively (no credential prompt for private repos), with
  only the https protocol allowed, ``--`` before the URL (no option injection),
  symlinks checked out as plain files (they cannot point the scanner outside the
  clone), no submodules, and a timeout.
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import urllib.parse

# Clone size cap: a clone whose temp dir grows past this many megabytes is killed
# and deleted, so a single huge (or runaway) repository can't fill the disk. This
# bounds total on-disk size, which --depth 1 and the timeout alone do not. Set
# SBVF_CLONE_MAX_MB=0 to disable the cap.
CLONE_MAX_MB = int(os.environ.get("SBVF_CLONE_MAX_MB") or "1024")

# host -> human name. Matched exactly (after stripping an optional "www.").
ALLOWED_HOSTS = {"github.com": "GitHub", "gitlab.com": "GitLab",
                 "bitbucket.org": "Bitbucket"}

# Built-in hosts that use flat "owner/repo" paths. Every other accepted host
# (gitlab.com and self-hosted hosts) is parsed GitLab-style: nested groups and
# a "/-/" web-UI separator.
_OWNER_REPO_HOSTS = {"github.com", "bitbucket.org"}

_SEGMENT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
# A conservative hostname (at least one dot, no scheme/port/path).
_HOSTNAME = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


class RepoURLError(ValueError):
    """The text is not an accepted remote-repository URL."""


def _git_env() -> dict:
    """Environment for running git non-interactively (no credential/SSH prompts)."""
    return dict(os.environ, GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never",
                GIT_ASKPASS="echo", SSH_ASKPASS="echo")


def _extra_hosts() -> dict:
    """Self-hosted git hosts added via the ``SBVF_EXTRA_GIT_HOSTS`` env var.

    The value is a comma/semicolon/space-separated list of hostnames (e.g.
    ``gitlab.corp.example.com`` for an internal GitLab). They are validated as
    hostnames, parsed GitLab-style, and -- like the built-ins -- cloned over
    https only. Returns ``{host: host}`` (the host doubles as its display name).
    """
    out = {}
    for tok in re.split(r"[,;\s]+", os.environ.get("SBVF_EXTRA_GIT_HOSTS", "")):
        h = tok.strip().lower()
        if h.startswith("www."):
            h = h[4:]
        if h and h not in ALLOWED_HOSTS and _HOSTNAME.match(h):
            out[h] = h
    return out


def allowed_hosts() -> dict:
    """The effective accepted hosts: the built-ins plus ``SBVF_EXTRA_GIT_HOSTS``."""
    return {**ALLOWED_HOSTS, **_extra_hosts()}


# Userinfo (``user:token@``) that git may echo back inside a URL in its stderr.
_CREDS_RE = re.compile(r"(?i)(https?://)[^/@\s]+@")


def scrub_credentials(text: str) -> str:
    """Strip any ``user:token@`` userinfo from URLs in *text*.

    Git error output can echo the authenticated clone URL, which would leak the
    token into the SSE stream, the dashboard and the database. Replace the
    userinfo with ``***@`` so nothing sensitive is surfaced or stored.
    """
    return _CREDS_RE.sub(r"\1***@", text or "")


def _wants_credentials(host: str) -> bool:
    """Whether a clone of *host* may use the machine's git credentials.

    By default SBVF clones anonymously (public repos only). Private repos the
    operator can already reach from their own terminal are supported when either
    ``SBVF_GIT_USE_CREDENTIALS`` is truthy (all hosts) or *host* is one they added
    via ``SBVF_EXTRA_GIT_HOSTS`` (a self-hosted host they explicitly trust, e.g. an
    internal GitLab). When enabled, git's configured credential helper supplies the
    token; SBVF never sees or stores it.
    """
    if os.environ.get("SBVF_GIT_USE_CREDENTIALS", "").strip().lower() in (
            "1", "true", "yes", "on"):
        return True
    h = (host or "").lower()
    if h.startswith("www."):
        h = h[4:]
    return h in _extra_hosts()


def uses_credentials(url: str) -> bool:
    """Whether cloning *url* will use the machine's git credential helper.

    Lets the UI surface a visible "using your git credentials" step. Returns
    ``False`` for a URL that does not validate rather than raising.
    """
    try:
        host = (urllib.parse.urlparse(normalize_repo_url(url)).hostname or "").lower()
    except RepoURLError:
        return False
    return _wants_credentials(host)


def is_repo_url(text: str) -> bool:
    """True if *text* looks like a remote URL (as opposed to a local folder)."""
    t = (text or "").strip().lower()
    return "://" in t or t.startswith("git@") or t.startswith(
        tuple(h + "/" for h in allowed_hosts())) or t.startswith("www.")


def normalize_repo_url(text: str) -> str:
    """Validate *text* and return the canonical ``https://host/owner/repo.git``.

    Raises :class:`RepoURLError` with a user-facing message otherwise.
    """
    raw = (text or "").strip()
    if raw.lower().startswith("git@"):
        raise RepoURLError("SSH URLs are not supported; paste the https:// URL instead")
    if "://" not in raw:                         # "github.com/owner/repo"
        raw = "https://" + raw
    p = urllib.parse.urlparse(raw)
    if p.scheme.lower() != "https":
        raise RepoURLError("only https:// repository URLs are accepted")
    if p.username or p.password:
        raise RepoURLError("URLs containing credentials are not accepted")
    try:
        port = p.port
    except ValueError:
        port = -1
    if port is not None:
        raise RepoURLError("URLs with an explicit port are not accepted")
    host = (p.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if host not in allowed_hosts():
        raise RepoURLError(
            "only GitHub, GitLab and Bitbucket repositories (or a host listed in "
            f"SBVF_EXTRA_GIT_HOSTS) are supported (got '{host or raw}')")

    segs = [s for s in urllib.parse.unquote(p.path).split("/") if s]
    if host in _OWNER_REPO_HOSTS:                 # GitHub/Bitbucket: owner/repo
        segs = segs[:2]
    else:                                         # GitLab-style (incl. self-hosted)
        if "-" in segs:                           # .../group/sub/repo/-/tree/main
            segs = segs[:segs.index("-")]
    if segs and segs[-1].endswith(".git"):
        segs[-1] = segs[-1][:-4]
    if len(segs) < 2:
        raise RepoURLError(f"expected https://{host}/<owner>/<repository>")
    for s in segs:
        if not _SEGMENT.match(s) or ".." in s:
            raise RepoURLError(f"invalid repository path segment '{s}'")
    return f"https://{host}/{'/'.join(segs)}.git"


# A conservative git branch name: letters/digits and . _ / - only, no leading
# dash (so it can't be read as a git option) and no "..".
_BRANCH_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._/-]*$")


def _tree_size_over(path: str, cap_bytes: int) -> bool:
    """True as soon as the files under *path* total more than *cap_bytes* (early-out)."""
    total = 0
    for root, _dirs, files in os.walk(path):   # os.walk does not follow dir symlinks
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
            if total > cap_bytes:
                return True
    return False


def _kill_tree(proc, own_session: bool = False) -> None:
    """Kill *proc* and its descendants. ``git clone`` spawns helper processes
    (git-remote-https, askpass, …) that can inherit the stdout/stderr pipes, so
    killing only the direct child can leave ``communicate()`` blocked on a pipe the
    grandchildren still hold. On Windows use ``taskkill /T`` for the whole tree.

    On POSIX the process group is killed only when *own_session* is true — i.e. the
    caller started the child in its own session (``start_new_session``). When it is
    false the child shares *our* process group (the CLI path, where a new session
    would stop Ctrl+C reaching git), so group-killing would take down the scanner
    itself; kill just the child instead."""
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif own_session:
            try:
                os.killpg(os.getpgid(proc.pid), 9)   # SIGKILL the clone's own group
            except (ProcessLookupError, PermissionError):
                proc.kill()
        else:
            proc.kill()                              # shares our group — never killpg
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _watch_clone(proc, path: str, cap_bytes: int, flag: dict,
                 stop: "threading.Event", abort=None, own_session: bool = False) -> None:
    """Kill *proc* (and its children) when its clone dir *path* grows past
    *cap_bytes* (sets ``flag['over']``) or when *abort* — an optional
    ``threading.Event`` signalling that the client has gone away — is set (sets
    ``flag['aborted']``). With *cap_bytes* 0 the size check is skipped (e.g. an
    abort-only watcher over ``git ls-remote``, which writes nothing to disk); with
    *abort* None only the size cap applies (the CLI path). *own_session* is passed
    through to :func:`_kill_tree` so the process group is killed only when the child
    has its own session."""
    while not stop.wait(0.5):
        if proc.poll() is not None:
            return
        if abort is not None and abort.is_set():
            flag["aborted"] = True
            _kill_tree(proc, own_session)
            return
        if cap_bytes and _tree_size_over(path, cap_bytes):
            flag["over"] = True
            _kill_tree(proc, own_session)
            return


def _clone_git_config(use_creds: bool):
    """Shared git ``-c`` flags and environment for a network git command.

    Both :func:`clone_repo` and :func:`list_remote_branches` talk to a remote, so
    they share the https-only protocol lock-down and the credential handling.
    Returns ``(cfg, env)``."""
    cfg = ["-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
           "-c", "core.symlinks=false"]
    if use_creds:
        # Let git use the machine's configured credential helper (GCM, store,
        # netrc ...) so private repos the user can already clone in their terminal
        # work here too. GIT_TERMINAL_PROMPT=0 still prevents a blocking text prompt.
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    else:
        # Anonymous: actively disable every credential path (public repos only) so
        # a pasted URL can't trigger a credential prompt or leak a token.
        env = _git_env()
        cfg += ["-c", "credential.helper="]
    return cfg, env


def _clone_hint(use_creds: bool) -> str:
    """The "why did this fail" hint appended to a clone/ls-remote error."""
    if use_creds:
        return "Check that your git credential helper has access to it."
    return ("Is the repository public? For a private repo set "
            "SBVF_GIT_USE_CREDENTIALS=1 (or add the host to SBVF_EXTRA_GIT_HOSTS) "
            "to use your git credentials.")


def _parse_ls_remote(text: str):
    """Parse ``git ls-remote --symref`` output into ``(branches, default)``.

    Each line is either the symref for HEAD — ``ref: refs/heads/<name>\\tHEAD`` —
    which names the default branch, or ``<sha>\\trefs/heads/<name>`` for a branch.
    Only ``refs/heads/`` refs are kept (tags, pull refs and any peeled ``^{}`` line
    are ignored); the default branch is placed first when it is among the heads.

    Branch *names* are **not** filtered here — :func:`clone_repo` validates the one
    name it is actually asked to clone (with :data:`_BRANCH_RE`). Dropping odd names
    at this stage would make the membership check and the single-branch short-cut in
    the caller silently wrong. A pure function, unit-testable without the network."""
    default = ""
    heads = []
    seen = set()
    for raw in (text or "").splitlines():
        line = raw.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("ref: "):
            ref, _tab, target = line[len("ref: "):].partition("\t")
            if target.strip() == "HEAD" and ref.startswith("refs/heads/"):
                default = ref[len("refs/heads/"):]
            continue
        _sha, tab, ref = line.partition("\t")
        if not tab:
            continue
        ref = ref.strip()
        if not ref.startswith("refs/heads/"):
            continue
        name = ref[len("refs/heads/"):]
        if not name or name.endswith("^{}"):
            continue
        if name not in seen:
            seen.add(name)
            heads.append(name)
    if default and default in heads:        # move default to the front when present
        heads.remove(default)
        heads.insert(0, default)
    return heads, default


def list_remote_branches(url: str, timeout: int = 60, abort=None):
    """Return ``(branches, default)`` for a remote repo **without cloning it**.

    Runs ``git ls-remote --symref`` (which downloads only the ref advertisement, not
    any commit content) so the dashboard's branch picker can offer branches and the
    caller can then shallow-clone just the chosen one — instead of fetching the tip
    of every branch. Same URL allow-listing, https-only config and credential
    handling as :func:`clone_repo`.

    *abort* is an optional ``threading.Event``: when set the process is killed and a
    ``RuntimeError`` raised, so a dashboard scan whose client disconnected while the
    branch list was being fetched frees its slot instead of holding it. Raises
    :class:`RepoURLError` for a rejected URL and ``RuntimeError`` on failure.
    """
    clean = normalize_repo_url(url)
    host = (urllib.parse.urlparse(clean).hostname or "").lower()
    use_creds = _wants_credentials(host)
    cfg, env = _clone_git_config(use_creds)
    # No ref patterns: the server advertises every ref regardless, so patterns only
    # filter client-side (no bandwidth saving) and a literal ``refs/heads/*`` can
    # misbehave on older git. Fetch all refs and keep refs/heads/ in the parser.
    cmd = ["git", *cfg, "ls-remote", "--symref", "--", clean]
    own_session = abort is not None and os.name != "nt"
    popen_kw = {"start_new_session": True} if own_session else {}
    try:
        # Decode as UTF-8 (git's ref output is UTF-8), not the locale codec: we read
        # every ref here, so a non-ASCII tag/branch name would otherwise raise a
        # decode error under a legacy console (cp1252 on Windows) — cf. #134/#135.
        proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, encoding="utf-8", errors="replace",
                                **popen_kw)
    except FileNotFoundError:
        raise RuntimeError("git is not installed or not on PATH")

    aborted = {"over": False, "aborted": False}
    stop = threading.Event()
    watcher = None
    if abort is not None:
        watcher = threading.Thread(
            target=_watch_clone,
            args=(proc, "", 0, aborted, stop, abort, own_session), daemon=True)
        watcher.start()
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(proc, own_session)
        proc.communicate()
        stop.set()
        if watcher is not None:
            watcher.join(timeout=2)
        raise RuntimeError(f"listing branches of {clean} timed out after {timeout}s")
    finally:
        stop.set()
        if watcher is not None:
            watcher.join(timeout=2)

    if aborted.get("aborted"):
        raise RuntimeError(f"listing branches of {clean} was cancelled")
    if proc.returncode != 0:
        lines = [ln for ln in (err or "").splitlines() if ln.strip()]
        detail = scrub_credentials(lines[-1].strip() if lines
                                   else f"exit code {proc.returncode}")
        raise RuntimeError(f"could not list branches of {clean} ({detail}). "
                           f"{_clone_hint(use_creds)}")
    return _parse_ls_remote(out)


def clone_repo(url: str, timeout: int = 300, branch=None, abort=None) -> str:
    """Shallow-clone an accepted repository URL into a new temp dir; return it.

    The caller owns the directory and should delete it with :func:`remove_tree`.
    Raises :class:`RepoURLError` for a rejected URL (or a bad *branch* name) and
    ``RuntimeError`` if the clone fails (not found, private, network error, timeout,
    or *abort*).

    The clone is always ``--single-branch``. With *branch* given, that branch is
    fetched (``--branch``); otherwise the remote's default branch. Branch selection
    is resolved up front with :func:`list_remote_branches` so only the one chosen
    branch is ever downloaded.

    *abort* is an optional ``threading.Event``: when it is set the clone is killed
    and a ``RuntimeError`` raised, so a dashboard scan whose client has disconnected
    does not keep a possibly-large clone running. It defaults to ``None`` (the CLI
    path), leaving the behaviour unchanged.
    """
    if branch is not None:
        if not branch or ".." in branch or not _BRANCH_RE.match(branch):
            raise RepoURLError(f"invalid branch name '{branch}'")
    clean = normalize_repo_url(url)
    host = (urllib.parse.urlparse(clean).hostname or "").lower()
    use_creds = _wants_credentials(host)
    dest = tempfile.mkdtemp(prefix="sbvf_sast_")
    cfg, env = _clone_git_config(use_creds)
    scope = ["--single-branch"]
    if branch is not None:
        scope += ["--branch", branch]
    cmd = ["git", *cfg, "clone", "--depth", "1", *scope, "--no-tags",
           "--", clean, dest]
    # Run under Popen (not subprocess.run) so a background watcher can kill the
    # clone the moment it exceeds the size cap, instead of only bounding it by time.
    # When an *abort* is in play, start the clone in its own process group/session
    # on POSIX so the watcher can kill the whole tree (git's helpers included); the
    # CLI path (abort None) keeps the default group so Ctrl+C still reaches git.
    own_session = abort is not None and os.name != "nt"
    popen_kw = {"start_new_session": True} if own_session else {}
    try:
        # Decode git's output as UTF-8 (not the locale codec) so a non-ASCII branch
        # name or error message can't raise a decode error under a legacy console.
        proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, encoding="utf-8", errors="replace",
                                **popen_kw)
    except FileNotFoundError:
        remove_tree(dest)
        raise RuntimeError("git is not installed or not on PATH")

    cap_bytes = CLONE_MAX_MB * 1024 * 1024 if CLONE_MAX_MB > 0 else 0
    oversize = {"over": False, "aborted": False}
    stop = threading.Event()
    watcher = None
    if cap_bytes or abort is not None:
        watcher = threading.Thread(
            target=_watch_clone,
            args=(proc, dest, cap_bytes, oversize, stop, abort, own_session),
            daemon=True)
        watcher.start()
    try:
        _out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(proc, own_session)
        proc.communicate()
        stop.set()                       # stop the watcher before deleting the dir
        if watcher is not None:
            watcher.join(timeout=2)
        remove_tree(dest)
        raise RuntimeError(f"cloning {clean} timed out after {timeout}s")
    finally:
        stop.set()
        if watcher is not None:
            watcher.join(timeout=2)

    if oversize.get("aborted"):
        remove_tree(dest)
        raise RuntimeError(f"cloning {clean} was cancelled")
    if oversize["over"]:
        remove_tree(dest)
        raise RuntimeError(f"{clean} exceeds the {CLONE_MAX_MB} MB clone size limit "
                           f"(raise or disable it with SBVF_CLONE_MAX_MB)")
    if proc.returncode != 0:
        remove_tree(dest)
        lines = [ln for ln in (err or "").splitlines() if ln.strip()]
        detail = scrub_credentials(lines[-1].strip() if lines
                                   else f"exit code {proc.returncode}")
        raise RuntimeError(f"could not clone {clean} ({detail}). {_clone_hint(use_creds)}")
    return dest


def _git(clone_dir: str, *args: str, timeout: int = 60):
    """Run ``git -C clone_dir <args>`` non-interactively and return the result."""
    return subprocess.run(["git", "-C", clone_dir, *args], check=True, env=_git_env(),
                          timeout=timeout, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def is_git_repo(path: str) -> bool:
    """True if *path* is inside a git working tree (so its branches can be listed)."""
    if not os.path.isdir(path):
        return False
    try:
        return _git(path, "rev-parse", "--is-inside-work-tree").stdout.strip() == "true"
    except (subprocess.SubprocessError, OSError):
        return False


def list_branches(repo_dir: str):
    """Return ``(branches, current)`` for a git repo at *repo_dir*.

    Works for both a clone (branches live under ``refs/remotes/origin``) and a local
    working tree (branches under ``refs/heads``): the two ref spaces are unioned,
    the ``origin/`` prefix and the
    symbolic ``HEAD`` dropped, and *current* is the checked-out branch. On any git
    failure returns ``([], "")`` so the caller can fall back to the default branch.
    """
    try:
        out = _git(repo_dir, "for-each-ref", "--format=%(refname:short)",
                   "refs/heads", "refs/remotes/origin")
    except (subprocess.SubprocessError, OSError):
        return [], ""
    branches = []
    for line in out.stdout.splitlines():
        name = line.strip()
        # Skip the remote's symbolic HEAD, which shows up as "origin" or
        # "origin/HEAD" (and as "origin/HEAD -> origin/main" from `git branch -r`).
        if not name or name == "origin" or name.endswith("/HEAD") or "->" in name:
            continue
        if name.startswith("origin/"):
            name = name[len("origin/"):]
        if name and name != "HEAD":
            branches.append(name)
    seen = set()
    branches = [b for b in branches if not (b in seen or seen.add(b))]
    try:
        current = _git(repo_dir, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
    except (subprocess.SubprocessError, OSError):
        current = ""
    if current and current not in branches:
        branches.insert(0, current)
    return branches, current


def export_branch(src_dir: str, branch: str) -> str:
    """Export *branch* of the git repo at *src_dir* to a fresh temp dir and return it.

    Uses ``git archive`` (a read-only snapshot of the branch's committed tree) so
    the user's own working tree is never touched or switched. The caller owns the
    returned directory and deletes it with :func:`remove_tree`. Validates the name;
    raises :class:`RepoURLError` for a bad name and ``RuntimeError`` on failure.
    """
    import tarfile
    if not branch or ".." in branch or not _BRANCH_RE.match(branch):
        raise RepoURLError(f"invalid branch name '{branch}'")
    dest = tempfile.mkdtemp(prefix="sbvf_branch_")
    tar_path = os.path.join(dest, "_tree.tar")
    try:
        with open(tar_path, "wb") as fh:
            subprocess.run(["git", "-C", src_dir, "archive", "--format=tar", branch],
                           check=True, env=_git_env(), timeout=120,
                           stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.PIPE)
        with tarfile.open(tar_path) as tf:
            tf.extractall(dest, filter="data")   # our own archive of a local repo
        os.remove(tar_path)
    except subprocess.TimeoutExpired:
        remove_tree(dest)
        raise RuntimeError(f"exporting branch '{branch}' timed out")
    except subprocess.CalledProcessError as exc:
        remove_tree(dest)
        lines = [ln for ln in (exc.stderr.decode("utf-8", "replace") if
                 isinstance(exc.stderr, bytes) else (exc.stderr or "")).splitlines()
                 if ln.strip()]
        detail = lines[-1].strip() if lines else f"exit code {exc.returncode}"
        raise RuntimeError(f"could not export branch '{branch}' ({detail})")
    except (OSError, tarfile.TarError) as exc:
        remove_tree(dest)
        raise RuntimeError(f"could not export branch '{branch}' ({exc})")
    return dest


def checkout_branch(clone_dir: str, branch: str) -> None:
    """Check out *branch* in *clone_dir*. Validates the name first.

    Raises :class:`RepoURLError` for an unacceptable name and ``RuntimeError`` if
    git cannot switch to it.
    """
    if not branch or ".." in branch or not _BRANCH_RE.match(branch):
        raise RepoURLError(f"invalid branch name '{branch}'")
    try:
        _git(clone_dir, "checkout", branch, timeout=120)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"checking out branch '{branch}' timed out")
    except subprocess.CalledProcessError as exc:
        lines = [ln for ln in (exc.stderr or "").splitlines() if ln.strip()]
        detail = lines[-1].strip() if lines else f"exit code {exc.returncode}"
        raise RuntimeError(f"could not check out branch '{branch}' ({detail})")
    except FileNotFoundError:
        raise RuntimeError("git is not installed or not on PATH")


def remove_tree(path: str) -> None:
    """Delete *path* recursively, clearing read-only bits (git objects on Windows)."""
    def _onerror(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass
    if path and os.path.isdir(path):
        shutil.rmtree(path, onerror=_onerror)
