"""Authentication endpoints for the SBVF dashboard (register / login / logout).

``AuthMixin`` is mixed into ``UIHandler``; it uses the session-cookie and
current-user helpers that stay on the handler (``_set_session_cookie``,
``_current_user``, ``_session_token`` ...). Meaningful only when ``SBVF_AUTH``
is on; the handlers degrade to 404 otherwise.
"""
from __future__ import annotations

from sbvf import store


class AuthMixin:
    # ---- authentication endpoints (only meaningful when SBVF_AUTH is on) ------
    def _auth_me(self):
        """Report auth state and, when signed in, the current user. Always answers,
        so the frontend can discover whether multi-user is enabled."""
        if not store.auth.auth_enabled():
            return self._json({"authenticated": False, "auth_enabled": False})
        user = self._current_user()
        self._json({"authenticated": user is not None, "auth_enabled": True,
                    "user": user})

    def _auth_off(self):
        self._json({"message": "multi-user auth is not enabled (set SBVF_AUTH with a "
                               "configured database)."}, code=404)

    def _register(self):
        if not store.auth.auth_enabled():
            return self._auth_off()
        body = self._read_json_body()
        username = str(body.get("username", "") or "").strip()
        password = str(body.get("password", "") or "")
        problem = store.auth.username_problem(username) or store.auth.password_problem(password)
        if problem:
            return self._json({"message": problem}, code=400)
        user = store.repository.create_user(username, password)
        if user is None:
            return self._json({"message": "username is already taken"}, code=409)
        token = store.repository.create_session(user["id"])   # auto-login on register
        if token is None:
            return self._json({"message": "could not start a session"}, code=500)
        self._json({"ok": True, "user": user}, code=201,
                   headers=self._set_session_cookie(token, store.auth.SESSION_TTL_SECONDS))

    def _login(self):
        if not store.auth.auth_enabled():
            return self._auth_off()
        body = self._read_json_body()
        username = str(body.get("username", "") or "").strip()
        password = str(body.get("password", "") or "")
        user = store.repository.verify_user(username, password)
        if user is None:
            return self._json({"message": "invalid username or password"}, code=401)
        token = store.repository.create_session(user["id"])
        if token is None:
            return self._json({"message": "could not start a session"}, code=500)
        self._json({"ok": True, "user": user},
                   headers=self._set_session_cookie(token, store.auth.SESSION_TTL_SECONDS))

    def _logout(self):
        if not store.auth.auth_enabled():
            return self._auth_off()
        store.repository.delete_session(self._session_token())
        self._json({"ok": True}, headers=self._set_session_cookie("", 0))

