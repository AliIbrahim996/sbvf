"""Activity-log and AI-agents endpoints for the SBVF dashboard.

``AiRoutesMixin`` (mixed into ``UIHandler``) serves the cross-scan activity log,
the AI-provider status, a scan's stored AI analysis, the streaming agents run,
free-text Q&A and the chat history. The optional AI layer (``sbvf.agents``) is
imported lazily so the dashboard runs with no provider configured.
"""
from __future__ import annotations

from ui.common import requires_db, _int_param
from sbvf import store


class AiRoutesMixin:
    @requires_db
    def _list_activity(self):
        qs = self._query()
        # The activity log is a cross-scan audit trail; in multi-user mode restrict
        # it to admins so it cannot reveal other users' scans. (Per-user activity
        # scoping is a follow-up.)
        _, is_admin = self._scope()
        if store.auth.auth_enabled() and not is_admin:
            return self._json({"enabled": True, "activity": [], "admin_only": True})
        limit = _int_param(qs, "limit", 100, 1, 500)
        sid = qs.get("scan_id", [None])[0]
        scan_id = _int_param(qs, "scan_id", 1, 1, 1_000_000) if sid not in (None, "") else None
        self._json({"enabled": True,
                    "activity": store.repository.list_activity(limit, scan_id)})

    # ---- AI-agents layer (lazy import; degrades when no provider configured) ----
    def _ai_status(self):
        from sbvf import agents  # lazy: optional AI layer
        self._json({"enabled": agents.is_enabled(),
                    "providers": agents.available_providers()})

    @requires_db
    def _get_scan_ai(self, raw_id):
        scan_id = self._scan_id(raw_id)
        owner_id, is_admin = self._scope()
        if store.repository.get_scan(scan_id, owner_id=owner_id, is_admin=is_admin) is None:
            return self._json({"message": "scan not found"}, code=404)
        self._json(store.repository.get_ai(scan_id))

    def _run_agents(self, raw_id):
        """Run the selected AI agents over a stored scan, streaming progress as SSE.

        Consumed by the frontend via a streaming fetch (not EventSource, since this
        is a POST). Each ``on_progress`` event is written as one SSE frame.
        """
        from sbvf import agents  # lazy: optional AI layer
        # Read the body before parsing the id, so a bad id (-> BadRequest -> 400)
        # never leaves an unread POST body on the socket.
        body = self._read_json_body()
        scan_id = self._scan_id(raw_id)

        # Ownership gate (auth on): don't run agents over someone else's scan.
        owner_id, is_admin = self._scope()
        if (store.is_enabled() and owner_id is not None
                and store.repository.get_scan(scan_id, owner_id=owner_id,
                                              is_admin=is_admin) is None):
            return self._json({"message": "scan not found"}, code=404)

        self._start_sse()

        try:
            if not store.is_enabled():
                self._sse("agents_error", {"message":
                          "AI analysis requires the database service (set DATABASE_URL)."})
                return
            if not agents.is_enabled():
                self._sse("agents_error", {"message":
                          "No AI provider is configured. Set ANTHROPIC_API_KEY, "
                          "OPENAI_API_KEY or OLLAMA_URL to enable AI analysis."})
                return
            agents.runner.run_finding_agents(
                scan_id,
                agents=body.get("agents") or None,
                provider_name=body.get("provider") or None,
                on_progress=lambda event, data: self._sse(event, data),
            )
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            try:
                self._sse("agents_error", {"message": str(exc)})
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _ask(self):
        """Answer a natural-language question over the stored scan history (JSON)."""
        from sbvf import agents  # lazy: optional AI layer
        body = self._read_json_body()
        question = (body.get("question") or "").strip()
        if not question:
            return self._json({"message": "question is required"}, code=400)
        if not store.is_enabled():
            return self._json({"enabled": False, "message":
                              "Q&A requires the database service (set DATABASE_URL)."},
                              code=503)
        if not agents.is_enabled():
            return self._json({"enabled": False, "message":
                              "No AI provider is configured. Set ANTHROPIC_API_KEY, "
                              "OPENAI_API_KEY or OLLAMA_URL to enable Q&A."}, code=503)
        try:
            sid = body.get("scan_id")
            scan_id = int(sid) if sid not in (None, "") else None
        except (TypeError, ValueError):
            scan_id = None
        if scan_id is not None and scan_id < 1:
            scan_id = None   # 0/negative is not a real scan id -> global thread
        owner_id, is_admin = self._scope()
        result = agents.runner.answer_question(
            question, scan_id=scan_id, provider_name=(body.get("provider") or None),
            owner_id=owner_id, is_admin=is_admin)
        if not result.get("ok"):
            return self._json({"message": result.get("error", "Q&A failed")}, code=502)
        self._json(result)

    @requires_db
    def _list_chat(self):
        qs = self._query()
        limit = _int_param(qs, "limit", 50, 1, 200)
        sid = qs.get("scan_id", [None])[0]
        try:
            scan_id = int(sid) if sid not in (None, "") else None
        except (TypeError, ValueError):
            scan_id = None
        if scan_id is not None and scan_id < 1:
            scan_id = None   # 0/negative is not a real scan id -> global thread
        self._json({"enabled": True, "messages": store.repository.list_chat(limit, scan_id)})

