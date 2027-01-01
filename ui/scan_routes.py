"""Stored-scan read/export/delete endpoints for the SBVF dashboard.

``ScanRoutesMixin`` (mixed into ``UIHandler``) serves the scan history list, a
single scan, its export (JSON / SARIF / CSV / HTML) and delete. All are scoped
to the current user via ``self._scope()`` and gated on persistence by
``requires_db``.
"""
from __future__ import annotations

import json

from ui.common import BadRequest, requires_db, _int_param
from sbvf import store


class ScanRoutesMixin:
    @requires_db
    def _list_scans(self):
        qs = self._query()
        limit = _int_param(qs, "limit", 50, 1, 200)
        offset = _int_param(qs, "offset", 0, 0, 1_000_000)
        owner_id, is_admin = self._scope()
        self._json({"enabled": True,
                    "scans": store.repository.list_scans(limit, offset,
                                                         owner_id=owner_id, is_admin=is_admin)})

    @requires_db
    def _get_scan(self, raw_id):
        scan_id = self._scan_id(raw_id)
        owner_id, is_admin = self._scope()
        scan = store.repository.get_scan(scan_id, owner_id=owner_id, is_admin=is_admin)
        if scan is None:
            return self._json({"message": "scan not found"}, code=404)
        self._json(scan)

    # format -> (Content-Type, file extension, text encoding)
    _EXPORT_FORMATS = {
        "json": ("application/json; charset=utf-8", "json", "utf-8"),
        "sarif": ("application/sarif+json; charset=utf-8", "sarif", "utf-8"),
        "csv": ("text/csv; charset=utf-8", "csv", "utf-8-sig"),
        "html": ("text/html; charset=utf-8", "html", "utf-8"),
    }

    @requires_db
    def _export_scan(self, raw_id):
        """Download a stored scan as JSON / SARIF / CSV / HTML (alongside the PDF).

        ``GET /api/scans/<id>/export?format=csv|html|json|sarif`` (default json)."""
        scan_id = self._scan_id(raw_id)
        fmt = (self._query().get("format", ["json"])[0] or "json").lower()
        if fmt not in self._EXPORT_FORMATS:
            raise BadRequest("format must be one of json, sarif, csv, html")
        owner_id, is_admin = self._scope()
        scan = store.repository.get_scan(scan_id, owner_id=owner_id, is_admin=is_admin)
        if scan is None:
            return self._json({"message": "scan not found"}, code=404)
        if fmt == "json":
            text = json.dumps(scan, ensure_ascii=False, indent=2)
        elif fmt == "sarif":
            from sbvf.sast.sarif import to_sarif
            text = json.dumps(to_sarif(scan), ensure_ascii=False, indent=2)
        elif fmt == "csv":
            from sbvf.sast.report import to_csv
            text = to_csv(scan)
        else:  # html
            from sbvf.sast.report import to_html
            text = to_html(scan)
        content_type, ext, encoding = self._EXPORT_FORMATS[fmt]
        body = text.encode(encoding)
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Disposition",
                         f'attachment; filename="sbvf-scan-{scan_id}.{ext}"')
        self.end_headers()
        self.wfile.write(body)

    @requires_db
    def _delete_scan(self, raw_id):
        scan_id = self._scan_id(raw_id)
        owner_id, is_admin = self._scope()
        ok = store.repository.delete_scan(scan_id, owner_id=owner_id, is_admin=is_admin)
        self._json({"deleted": ok}, code=200 if ok else 404)

