"""SAST scan execution and interactive branch selection for the dashboard.

``ScanStreamMixin`` carries the heavy scan-streaming internals; it is mixed into
``UIHandler`` (ahead of ``BaseHTTPRequestHandler``) so ``self`` still has the
request primitives (``_sse``, ``_json``, ``_start_sse`` ...). It defines no
``__init__``.
"""
from __future__ import annotations

import os
import select
import socket
import threading
import time
import urllib.parse
import uuid
from queue import Empty, Queue

from ui.common import (                         # also puts ROOT on sys.path
    ROOT, ClientGone, SAST_DIR, SAST_SAMPLES, UI_IS_LOCAL,
    _PENDING_BRANCH, _PENDING_LOCK, BRANCH_SELECT_TIMEOUT)
from sbvf.sast import (                          # noqa: E402
    scan_path, extract_routes, confirm_findings, TargetUnreachable)
from sbvf.sast.repo import (                     # noqa: E402
    allowed_hosts, RepoURLError, clone_repo, export_branch,
    is_git_repo, is_repo_url, list_branches, list_remote_branches,
    normalize_repo_url, remove_tree, uses_credentials)
from sbvf import store                           # noqa: E402


class ScanStreamMixin:
    def _watch_client_gone(self, gone: "threading.Event", stop: "threading.Event"):
        """Background poll that sets *gone* as soon as the SSE client's socket
        closes, so a scan notices a disconnect within ~0.5s even in a silent phase
        (a clone or the branch prompt) — not only on its next write. ``MSG_PEEK``
        reads without consuming bytes and touches only the read side of the socket,
        so it needs no lock with the writer. *stop* ends the watcher when the stream
        finishes normally."""
        conn = self.connection
        while not stop.is_set():
            try:
                readable, _, _ = select.select([conn], [], [], 0.5)
            except (OSError, ValueError):       # socket already closed/invalid
                gone.set()
                return
            if stop.is_set():
                return
            if not readable:
                continue
            try:
                peek = conn.recv(1, socket.MSG_PEEK)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                gone.set()
                return
            if peek == b"":                     # EOF -> peer closed
                gone.set()
                return
            # Unexpected client->server data on an SSE GET: MSG_PEEK leaves it in the
            # buffer, so select would stay readable and spin. Pace with a short wait.
            stop.wait(0.5)


    def _scan_stream(self, params):
        """Server-Sent Events stream for a static (SAST) source-code scan.

        *params* is the dict registered by ``_create_scan``. The ``path`` key is
        either a **local folder** or the URL of a **remote repository** on GitHub,
        GitLab or Bitbucket (shallow-cloned to a temp folder, scanned, then
        deleted). Without ``path``, ``sample`` selects a bundled vulnerable project.

        Any local folder is accepted while the dashboard is bound to localhost;
        if it is exposed on a network interface, local scans are confined to the
        project tree so it cannot be used to read arbitrary files.

        This is the orchestrator: it parses *params*, resolves the target (clone /
        local-branch export / bundled sample), runs the SAST scan, then the opt-in
        stages (OSV, slopsquat, live confirm, AI-risk) and persistence. Each stage
        is a helper below; the control flow and streamed events are unchanged.
        """
        sample = params.get("sample", "")
        custom = (params.get("path", "") or "").strip()
        confirm = (params.get("confirm", "") or "").strip()  # optional live-confirm URL
        want_osv = bool(params.get("osv"))       # optional known-CVE dependency lookup
        want_slopsquat = bool(params.get("slopsquat"))  # optional dependency-hallucination check
        # Maven version resolution only feeds the OSV lookup, so selecting it implies
        # the OSV scan; transitive implies resolution of the versions it fills in.
        want_maven_transitive = bool(params.get("maven_transitive"))
        want_maven_resolve = bool(params.get("maven_resolve")) or want_maven_transitive
        if want_maven_resolve:
            want_osv = True
        # Branch selection for a cloned repo: `branch_select` makes the stream
        # pause and prompt; `branch=<name>` checks that branch out directly.
        want_select = bool(params.get("branch_select"))
        want_branch = (params.get("branch", "") or "").strip()

        self._start_sse()

        # Notice a disconnected client within ~0.5s — in a silent phase too — so the
        # scan stops and its slot frees instead of running on for a gone browser.
        gone = threading.Event()
        stop_watch = threading.Event()
        watcher = threading.Thread(target=self._watch_client_gone,
                                   args=(gone, stop_watch), daemon=True)
        watcher.start()

        def on_step(step):
            if gone.is_set():
                raise ClientGone()
            self._sse("scan_step", {"kind": step.kind, "text": step.text,
                                    "data": step.data})

        cleanup = []              # temp dirs (clone / branch export) to delete, appended
                                  # the moment they exist so a later disconnect still frees them
        try:
            resolved = self._resolve_target(custom, sample, want_select,
                                            want_branch, gone, cleanup)
            if resolved is None:              # error already streamed
                return
            target, display_root, branch_label = resolved

            started = time.monotonic()
            result = scan_path(target, on_step=on_step)
            if branch_label:
                result["root"] = f"{display_root} @ {branch_label}"
                result["branch"] = branch_label
            elif is_repo_url(custom):         # a clone with no branch label
                result["root"] = display_root

            if want_osv:
                self._osv_stage(result, target, want_maven_resolve,
                                want_maven_transitive, on_step)
            if want_slopsquat:
                self._slopsquat_stage(result, target, on_step)
            if confirm:
                self._confirm_stage(result, target, confirm, on_step)

            # A client that left during a quiet network lookup (OSV / slopsquat)
            # emits no step there, so catch it before we persist and send: a
            # cancelled scan must not land in History or bill a scan_done.
            if gone.is_set():
                raise ClientGone()

            self._attach_ai_risk(result)
            self._persist_scan(result, params, custom, sample, started)
            self._sse("scan_done", result)
        except ClientGone:
            pass                    # client disconnected; stop quietly, slot frees
        except ConnectionError:     # BrokenPipe/Reset/Aborted: the write found it gone
            pass
        except Exception as exc:  # surface analyzer errors to the dashboard
            try:
                self._sse("scan_error", {"message": str(exc)})
            except ConnectionError:
                pass
        finally:
            stop_watch.set()
            watcher.join(timeout=1)
            for temp_dir in cleanup:
                remove_tree(temp_dir)

    # ---- target resolution ----------------------------------------------------

    def _resolve_target(self, custom, sample, want_select, want_branch, gone, cleanup):
        """Resolve what to scan into ``(target, display_root, branch_label)``.

        Returns ``None`` after streaming a ``scan_error`` so the caller stops. Any
        temp directory (a clone, or a local-branch export) is appended to *cleanup*
        the moment it exists, so a disconnect afterwards still deletes it.
        """
        if custom and is_repo_url(custom):
            return self._resolve_remote(custom, want_select, want_branch, gone, cleanup)
        if custom:
            return self._resolve_local(custom, want_select, want_branch, gone, cleanup)
        target = os.path.join(SAST_DIR, sample if sample in SAST_SAMPLES
                              else "php_native")
        return target, "", ""

    def _resolve_remote(self, custom, want_select, want_branch, gone, cleanup):
        """Clone a remote repository (the chosen branch only) and return its target."""
        try:
            url = normalize_repo_url(custom)
        except RepoURLError as exc:
            hosts = ", ".join(allowed_hosts().values())
            self._sse("scan_error", {"message": f"{exc}. Accepted: a local "
                                     f"folder or a {hosts} repository URL."})
            return None
        if uses_credentials(url):
            host = urllib.parse.urlparse(url).hostname or ""
            self._sse("scan_step", {"kind": "clone", "text":
                      f"Using your machine's git credentials for {host}",
                      "data": {}})
        choice = self._choose_remote_branch(url, want_select, want_branch, gone)
        if choice is None:                # error/timeout already streamed
            return None
        chosen_branch, branch_label = choice
        label = f", branch {chosen_branch}" if chosen_branch else ""
        self._sse("scan_step", {"kind": "clone", "text":
                  f"Cloning {url} (shallow, depth 1{label}) ...",
                  "data": {"repo": url}})
        try:
            clone_dir = clone_repo(url, branch=chosen_branch, abort=gone)
        except (RepoURLError, RuntimeError) as exc:
            if gone.is_set():           # the clone was cancelled, not broken
                raise ClientGone()
            self._sse("scan_error", {"message": str(exc)})
            return None
        cleanup.append(clone_dir)       # protected from here on, even if a step below fails
        self._sse("scan_step", {"kind": "clone", "text":
                  "Clone complete (the clone is deleted afterwards)", "data": {}})
        if branch_label:
            self._sse("scan_step", {"kind": "clone",
                      "data": {"branch": branch_label}, "text":
                      f"On branch '{branch_label}' - starting static analysis"})
        else:
            self._sse("scan_step", {"kind": "clone", "data": {},
                      "text": "Starting static analysis ..."})
        return clone_dir, url, branch_label

    def _choose_remote_branch(self, url, want_select, want_branch, gone):
        """Pick the branch to clone for a remote repo.

        Resolve the branch BEFORE cloning: ``git ls-remote`` lists branches without
        downloading them, so we then shallow-clone only the chosen branch instead of
        fetching the tip of every branch. Returns ``(chosen, label)`` where *chosen*
        is the branch to clone (``None`` = the remote's default branch) and *label*
        is what to display; returns bare ``None`` after streaming a ``scan_error`` or
        on a selection timeout. ``(None, label)`` is a valid default-branch choice —
        distinct from the ``None`` stop signal.
        """
        if not (want_select or want_branch):
            return None, ""
        self._sse("scan_step", {"kind": "clone", "data": {"repo": url},
                  "text": f"Listing branches of {url} ..."})
        try:
            branches, default = list_remote_branches(url, abort=gone)
        except RuntimeError as exc:
            if gone.is_set():
                raise ClientGone()
            self._sse("scan_error", {"message": str(exc)})
            return None
        if want_branch:
            # A named branch must really be a branch; otherwise `--branch` would also
            # accept a tag, and a typo gets the misleading "Is the repository public?"
            # hint.
            if branches and want_branch not in branches:
                self._sse("scan_error", {"message":
                          f"branch '{want_branch}' not found in {url}"})
                return None
            return want_branch, want_branch
        if len(branches) <= 1:      # nothing to choose
            # Clone the remote's default (no --branch, so an oddly named lone branch
            # still works), but label it with its name.
            return None, (branches[0] if branches else "")
        chosen = self._await_branch_choice(branches, default, gone)
        if chosen is None:          # timed out; error already streamed
            return None
        return chosen, chosen

    def _resolve_local(self, custom, want_select, want_branch, gone, cleanup):
        """Resolve a local folder target, optionally exporting a chosen branch."""
        target = os.path.abspath(os.path.expanduser(custom))
        error = self._local_target_error(target)
        if error:
            self._sse("scan_error", {"message": error})
            return None
        branch_label = ""
        # A local git working tree can offer its branches too; the user's checkout is
        # never switched (other branches are exported read-only).
        if (want_select or want_branch) and is_git_repo(target):
            # _resolve_branch appends any export it creates to *cleanup* the moment
            # it exists (before streaming its start step), so a disconnect during
            # that step still deletes the export.
            res = self._resolve_branch(target, want_select, want_branch,
                                       gone=gone, cleanup=cleanup)
            if res is None:
                return None
            branch_label, target, _export_dir = res
        return target, custom, branch_label

    # ---- opt-in stages (each mutates *result* and streams its own steps) -------

    def _osv_stage(self, result, target, want_maven_resolve, want_maven_transitive,
                   on_step):
        """Optional known-CVE dependency lookup (opt-in network, off by default).

        Mirrors scan_code's --osv: fold advisories into the finding set and
        re-derive counts so every surface treats them uniformly. A lookup failure is
        recorded in result["osv"]["error"] and never masquerades as "no advisories".
        """
        from sbvf.sast.osv import scan_lockfiles
        from sbvf.sast.engine import counts_of_dicts
        maven_note = (" with Maven transitive-tree walk" if want_maven_transitive
                      else " with Maven version resolution" if want_maven_resolve
                      else "")
        self._sse("scan_step", {"kind": "osv", "text":
                  f"Looking up pinned dependencies against OSV.dev (network)"
                  f"{maven_note} ...", "data": {}})
        # scan_lockfiles records network failures in report["error"], but a malformed
        # lockfile could still raise; like the confirm stage, never lose the static
        # result over the advisory lookup.
        try:
            osv_findings, osv_report = scan_lockfiles(
                target, maven_resolve=want_maven_resolve,
                maven_transitive=want_maven_transitive, on_step=on_step)
        except ClientGone:
            raise                      # a disconnect must stop the scan
        except Exception as exc:
            osv_findings, osv_report = [], {"error": str(exc)}
        result["osv"] = osv_report
        if osv_report.get("error"):
            self._sse("scan_step", {"kind": "osv", "text":
                      f"OSV lookup failed ({osv_report['error']}); "
                      f"no advisory data in this scan.", "data": {}})
        else:
            result["findings"].extend(osv_findings)
            result["counts"] = counts_of_dicts(result["findings"])
            # Surface what the Maven resolver added, when it ran.
            mvn = osv_report.get("maven") if want_maven_resolve else None
            if isinstance(mvn, dict):
                self._maven_summary_step(mvn)

    def _maven_summary_step(self, mvn):
        """Stream the Maven resolver's direct/transitive counts, when it ran."""
        bits = []
        if mvn.get("resolved"):
            bits.append(f"{mvn['resolved']} direct version(s) resolved")
        if mvn.get("transitive"):
            bits.append(
                f"{mvn['transitive']} transitive "
                f"({mvn.get('pinned', 0)} pinned, "
                f"{mvn.get('mediated', 0)} mediated)")
        if bits:
            tail = (" (tree partly walked)" if mvn.get("truncated")
                    else "")
            self._sse("scan_step", {"kind": "osv", "text":
                      "Maven: " + "; ".join(bits) + tail + ".",
                      "data": {}})

    def _slopsquat_stage(self, result, target, on_step):
        """Optional dependency-hallucination check (opt-in network, off by default).

        Mirrors scan_code's --slopsquat: declared dependency names are checked
        against PyPI/npm/Packagist; nonexistent names (hallucinated_dependency) and
        typo-squat lookalikes (suspicious_dependency) are folded into the finding set
        and counts re-derived. These populate the AI-risk panel's AI-specific tier.
        A failure never loses the static result.
        """
        from sbvf.sast.slopsquat import scan_declared
        from sbvf.sast.engine import counts_of_dicts
        self._sse("scan_step", {"kind": "slopsquat", "text":
                  "Checking declared dependency names against PyPI / npm / "
                  "Packagist (network) ...", "data": {}})
        try:
            slop_findings, slop_report = scan_declared(target, on_step=on_step)
        except ClientGone:
            raise                      # a disconnect must stop the scan
        except Exception as exc:
            slop_findings, slop_report = [], {"error": str(exc)}
        result["slopsquat"] = slop_report
        if slop_report.get("error"):
            self._sse("scan_step", {"kind": "slopsquat", "text":
                      f"Dependency-hallucination check failed "
                      f"({slop_report['error']}); no data in this scan.",
                      "data": {}})
        else:
            result["findings"].extend(slop_findings)
            result["counts"] = counts_of_dicts(result["findings"])

    def _confirm_stage(self, result, target, confirm, on_step):
        """Optional live confirmation: drive the search against a running instance of
        the app at a local base URL the user provides. This only sends requests to
        that URL (it never launches code), and Target refuses non-local hosts.
        Failure here must not lose the static result.
        """
        self._sse("scan_step", {"kind": "confirm", "text":
                  f"Confirming findings against {confirm} "
                  f"(connecting to your running app) ...", "data": {}})
        try:
            summary = confirm_findings(
                result["findings"], confirm,
                routes=extract_routes(target), on_step=on_step)
            self._sse("scan_step", {"kind": "confirm", "text":
                      f"Live confirmation: {summary['confirmed']} of "
                      f"{summary['attempted']} probe(s) reproduced, "
                      f"confirming {summary['findings']} finding(s) against "
                      f"the running app.", "data": summary})
        except (ValueError, TargetUnreachable) as exc:
            self._sse("scan_step", {"kind": "confirm", "text":
                      f"Live confirmation skipped: {exc}", "data": {}})
        except ClientGone:
            raise                      # a disconnect must stop the scan
        except Exception as exc:   # never lose the static result over confirm
            self._sse("scan_step", {"kind": "confirm", "text":
                      f"Live confirmation failed (static results kept): {exc}",
                      "data": {}})

    def _attach_ai_risk(self, result):
        """AI-risk profile lens (pure reporting over the final findings) so the
        dashboard shows the same tiers as `scan_code --ai-profile`. Computed here,
        server-side, from the authoritative Python catalog — no finding is added or
        mutated, and a failure never breaks the scan.
        """
        try:
            from sbvf.sast.ai_risk import ai_risk_profile
            result["ai_risk"] = ai_risk_profile(result)
        except Exception:
            pass

    def _persist_scan(self, result, params, custom, sample, started):
        """Persist the scan (best-effort; a DB failure must not break the stream)."""
        try:
            scan_type = ("repo" if (custom and is_repo_url(custom))
                         else "local" if custom else "sample")
            scan_id = store.repository.save_scan(
                result, target=(custom or sample),
                scan_type=scan_type,
                duration_ms=int((time.monotonic() - started) * 1000),
                owner_id=params.get("owner_id"))
            if scan_id is not None:
                result["scan_id"] = scan_id
        except Exception:
            pass

    def _resolve_branch(self, repo_dir, want_select, want_branch, gone=None,
                        cleanup=None):
        """Decide which branch of the **local** git working tree at *repo_dir* to scan.

        Returns ``(branch_label, scan_target, cleanup_dir)`` or ``None`` after
        streaming a ``scan_error`` so the caller stops. *branch_label* is ``""`` for
        "the default branch, no prompt". The user's checkout is never switched: the
        current branch scans in place, any other branch is exported to a temp dir
        (returned as both *scan_target* and *cleanup_dir*). When *cleanup* is given,
        an export is appended to it the instant it is created — before the start step
        is streamed — so a disconnect during that step still has it deleted.
        (A remote clone resolves its branch before cloning — see ``_scan_stream`` —
        so it never reaches here.)"""
        def materialize(branch, is_current):
            """Produce the scan target for *branch* and stream the start step.

            *is_current* (working tree already on this branch) means scan in place;
            any other branch is exported read-only so the checkout is untouched."""
            try:
                if is_current:
                    tgt, export_dir = repo_dir, None          # scan the working tree
                else:
                    tgt = export_branch(repo_dir, branch)  # non-destructive snapshot
                    export_dir = tgt
                    if cleanup is not None:
                        cleanup.append(tgt)   # protected before the step below is sent
            except (RepoURLError, RuntimeError) as exc:
                self._sse("scan_error", {"message": str(exc)})
                return None
            verb = "On" if is_current else "Exported"
            self._sse("scan_step", {"kind": "clone", "data": {"branch": branch},
                      "text": f"{verb} branch '{branch}' - starting static analysis"})
            return branch, tgt, export_dir

        if want_branch:
            current = list_branches(repo_dir)[1]
            return materialize(want_branch, want_branch == current)
        if not want_select:                      # legacy / CLI: default branch
            self._sse("scan_step", {"kind": "clone", "data": {},
                      "text": "Starting static analysis ..."})
            return "", repo_dir, None

        branches, current = list_branches(repo_dir)
        if len(branches) <= 1:                   # nothing to choose
            only = current or (branches[0] if branches else "")
            msg = (f"Branch '{only}' - starting static analysis" if only
                   else "Starting static analysis ...")
            self._sse("scan_step", {"kind": "clone", "data": {"branch": only},
                      "text": msg})
            return only, repo_dir, None

        chosen = self._await_branch_choice(branches, current, gone)
        if chosen is None:                       # timed out / disconnected
            return None
        return materialize(chosen, chosen == current)

    def _await_branch_choice(self, branches, current, gone=None):
        """Emit ``branch_prompt`` for *branches* and block until the client picks one.

        Polls in 0.5s slices (rather than one long blocking get) so a client that
        disconnects while the prompt is open is noticed within ~0.5s and its slot is
        freed, instead of holding it to the selection timeout. Returns the chosen
        branch name, or ``None`` after streaming a ``scan_error`` (selection timed
        out); raises :class:`ClientGone` if *gone* is set. Shared by the local
        working-tree path (:meth:`_resolve_branch`) and the remote-clone path."""
        token = uuid.uuid4().hex
        q: Queue = Queue()
        with _PENDING_LOCK:
            _PENDING_BRANCH[token] = {"queue": q, "branches": set(branches)}
        self._sse("branch_prompt", {"token": token, "branches": branches,
                                    "current": current})
        deadline = time.monotonic() + BRANCH_SELECT_TIMEOUT
        chosen = None
        try:
            while time.monotonic() < deadline:
                if gone is not None and gone.is_set():
                    raise ClientGone()
                try:
                    chosen = q.get(timeout=0.5)
                    break
                except Empty:
                    continue
        finally:
            with _PENDING_LOCK:
                _PENDING_BRANCH.pop(token, None)
        if not chosen:
            self._sse("scan_error", {"message": "Branch selection timed out - "
                      "please scan again and choose a branch."})
            return None
        return chosen

    def _local_target_error(self, target):
        """Return an error message if a local scan target is not acceptable."""
        if not os.path.exists(target):
            return f"local folder not found: {target}"
        if not UI_IS_LOCAL:
            root_real, target_real = os.path.realpath(ROOT), os.path.realpath(target)
            try:
                inside = os.path.commonpath([root_real, target_real]) == root_real
            except ValueError:
                inside = False   # different drive (Windows) -> outside the project
            if not inside:
                return ("the dashboard is exposed on the network, so local scans are "
                        "limited to the project folder; use a repository URL instead")
        return None

