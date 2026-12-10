"""GitHub and GitLab adapters for the review bot (see :mod:`sbvf.sast.mrbot`).

Each adapter does only three things: list the fingerprints already commented (so a
re-run never duplicates), post inline comments, and create-or-update the single
summary comment. HTTP is stdlib (:func:`sbvf.sast.mrbot.http_json`); the token is
sent only in a request header and never appears in a message or log line.

Inline comments are anchored to a line in the change. If the platform refuses an
anchor (the line is not part of the diff: HTTP 422 on GitHub, 400 on GitLab) the
finding is *rejected* back to the caller, which lists it in the summary instead of
failing the run.
"""
from __future__ import annotations

import re
import urllib.parse
from typing import Dict, Iterator, List, Optional, Set, Tuple

from .mrbot import FP_RE, SUMMARY_MARK, ApiError, http_json

MAX_PAGES = 50


def _next_link(link_header: Optional[str]) -> Optional[str]:
    """URL of ``rel="next"`` in a GitHub ``Link`` header, or None."""
    if not link_header:
        return None
    for part in link_header.split(","):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"', part)
        if m:
            return m.group(1)
    return None


def _header(headers: Dict[str, str], name: str) -> Optional[str]:
    """Case-insensitive response-header lookup."""
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return None


class GitHubAdapter:
    """Pull-request review comments via the GitHub REST API."""

    name = "github"

    def __init__(self, api_url: str, repo: str, number: int, token: str, head_sha: str):
        self.api = api_url.rstrip("/")
        self.repo = repo
        self.number = int(number)
        self.head = head_sha
        self.headers = {"Authorization": f"Bearer {token}",
                        "Accept": "application/vnd.github+json",
                        "X-GitHub-Api-Version": "2022-11-28",
                        "User-Agent": "sbvf-review"}
        self._summary_id: Optional[int] = None

    def _paged(self, path: str) -> Iterator[Dict]:
        url = f"{self.api}{path}{'&' if '?' in path else '?'}per_page=100"
        for _ in range(MAX_PAGES):
            if not url:
                return
            _, data, hdrs = http_json("GET", url, self.headers)
            for item in data or []:
                yield item
            url = _next_link(_header(hdrs, "Link"))

    def existing_fingerprints(self) -> Set[str]:
        fps: Set[str] = set()
        base = f"/repos/{self.repo}"
        for c in self._paged(f"{base}/pulls/{self.number}/comments"):
            fps.update(FP_RE.findall(c.get("body") or ""))
        for c in self._paged(f"{base}/issues/{self.number}/comments"):
            if SUMMARY_MARK in (c.get("body") or ""):
                self._summary_id = c.get("id")
        return fps

    def post_inline(self, items: List[Dict]) -> Tuple[int, List[Dict]]:
        """Post inline comments; returns ``(posted, rejected_items)``."""
        if not items:
            return 0, []
        base = f"{self.api}/repos/{self.repo}/pulls/{self.number}"
        review = {"commit_id": self.head, "event": "COMMENT",
                  "comments": [{"path": i["path"], "line": i["line"], "side": "RIGHT",
                                "body": i["body"]} for i in items]}
        try:
            http_json("POST", f"{base}/reviews", self.headers, review)
            return len(items), []
        except ApiError as exc:
            if exc.status != 422:
                raise
        # A review is all-or-nothing, so one anchor outside the diff rejects it all:
        # retry one comment at a time and keep the ones the platform does accept.
        posted, rejected = 0, []
        for i in items:
            try:
                http_json("POST", f"{base}/comments", self.headers,
                          {"body": i["body"], "commit_id": self.head, "path": i["path"],
                           "line": i["line"], "side": "RIGHT"})
                posted += 1
            except ApiError as exc:
                if exc.status != 422:
                    raise
                rejected.append(i)
        return posted, rejected

    def upsert_summary(self, body: str, create: bool = True) -> None:
        base = f"{self.api}/repos/{self.repo}"
        if self._summary_id:
            http_json("PATCH", f"{base}/issues/comments/{self._summary_id}", self.headers,
                      {"body": body})
        elif create:
            http_json("POST", f"{base}/issues/{self.number}/comments", self.headers,
                      {"body": body})


class GitLabAdapter:
    """Merge-request discussions via the GitLab REST API (self-hosted friendly:
    the API base comes from ``CI_API_V4_URL``)."""

    name = "gitlab"

    def __init__(self, api_url: str, project: str, iid: int, token: str,
                 job_token: bool = False):
        self.api = api_url.rstrip("/")
        self.project = urllib.parse.quote(str(project), safe="")
        self.iid = int(iid)
        self.headers = {("JOB-TOKEN" if job_token else "PRIVATE-TOKEN"): token,
                        "User-Agent": "sbvf-review"}
        self._summary_id: Optional[int] = None
        self._refs: Optional[Dict] = None

    @property
    def _mr(self) -> str:
        return f"{self.api}/projects/{self.project}/merge_requests/{self.iid}"

    def _paged(self, url: str) -> Iterator[Dict]:
        page = 1
        for _ in range(MAX_PAGES):
            sep = "&" if "?" in url else "?"
            _, data, hdrs = http_json("GET", f"{url}{sep}per_page=100&page={page}", self.headers)
            for item in data or []:
                yield item
            nxt = _header(hdrs, "X-Next-Page")
            if not nxt:
                return
            page = int(nxt)

    def existing_fingerprints(self) -> Set[str]:
        fps: Set[str] = set()
        for d in self._paged(f"{self._mr}/discussions"):
            for n in d.get("notes", []):
                body = n.get("body") or ""
                fps.update(FP_RE.findall(body))
                if SUMMARY_MARK in body:
                    self._summary_id = n.get("id")
        return fps

    def _diff_refs(self) -> Dict:
        if self._refs is None:
            _, data, _ = http_json("GET", self._mr, self.headers)
            refs = (data or {}).get("diff_refs") or {}
            if not refs.get("head_sha"):
                raise ApiError(0, "merge request has no diff_refs yet (is it empty?)")
            self._refs = refs
        return self._refs

    def post_inline(self, items: List[Dict]) -> Tuple[int, List[Dict]]:
        if not items:
            return 0, []
        refs = self._diff_refs()
        posted, rejected = 0, []
        for i in items:
            pos = {"position_type": "text", "base_sha": refs["base_sha"],
                   "start_sha": refs["start_sha"], "head_sha": refs["head_sha"],
                   "new_path": i["path"], "old_path": i["path"], "new_line": i["line"]}
            try:
                http_json("POST", f"{self._mr}/discussions", self.headers,
                          {"body": i["body"], "position": pos})
                posted += 1
            except ApiError as exc:
                if exc.status not in (400, 422):
                    raise
                rejected.append(i)             # the line is not part of the MR diff
        return posted, rejected

    def upsert_summary(self, body: str, create: bool = True) -> None:
        if self._summary_id:
            http_json("PUT", f"{self._mr}/notes/{self._summary_id}", self.headers,
                      {"body": body})
        elif create:
            http_json("POST", f"{self._mr}/notes", self.headers, {"body": body})
