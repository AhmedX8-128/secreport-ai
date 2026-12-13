import hashlib
import json
import os
import secrets
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from threading import BoundedSemaphore
from time import monotonic

from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

import gemini
from grouping import group_findings
from llm_input import outgoing_view, prepare_for_llm
from llm_output import unique_fields
from preprocessing import normalize_scan

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")
slots = BoundedSemaphore(2)


class InputError(Exception):
    def __init__(self, code, status=400):
        self.code, self.status = code, status


def read_report():
    if request.mimetype == "application/json":
        raw = request.get_data()
    elif request.mimetype == "multipart/form-data":
        file = request.files.get("file")
        if not file or not file.filename.lower().endswith(".json"):
            raise InputError("file")
        raw = file.read()
    else:
        raise InputError("format", 415)
    try:
        obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_fields)

        json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf8")
        return group_findings(normalize_scan(obj))
    except (ValueError, TypeError, RecursionError) as exc:

        msg = str(exc)
        if "nested instances" in msg:
            raise InputError("nested") from None
        if msg.startswith("Maximum 200"):
            raise InputError("too_many", 413) from None
        if "duplicate finding id" in msg or "Duplicate JSON" in msg:
            raise InputError("duplicate") from None
        if msg.startswith("Conflicting"):
            raise InputError("conflict") from None
        if isinstance(exc, json.JSONDecodeError):
            raise InputError("json") from None
        raise InputError("invalid") from None


def preview(scan, excerpts):
    prepared = prepare_for_llm(scan)
    payload = outgoing_view(prepared, excerpts)
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode()
    groups = []
    for source, g in zip(scan["groups"], prepared["groups"], strict=True):
        groups.append(
            {
                "group_id": g["group_id"],
                "type": g["type"],
                "name": g["raw_type"],
                "severity": g["severity"],
                "deduction": source["deduction"],
                "count": g["count"],
                "members": [
                    {
                        "id": m["finding_id"],
                        "location": m["location"],
                        "missing": m["evidence_missing"],
                        "truncated": m["evidence_truncated"],
                    }
                    for m in g["members"]
                ],
            }
        )
    return dict(
        score=scan["score"],
        grade=scan["grade"],
        groups=groups,
        findings=len(scan["findings"]),
        missing=sum(m["missing"] for g in groups for m in g["members"]),
        payload=payload,
        preview_id=hashlib.sha256(encoded).hexdigest(),
        fits=len(groups) <= 15 and len(encoded) <= 36000,
    )


def batches(payload):
    chunk = []
    for group in payload["groups"]:
        if (
            len(chunk) == 15
            or len(
                json.dumps(
                    {**payload, "groups": chunk + [group]}, ensure_ascii=False
                ).encode()
            )
            > 36000
        ):
            if chunk:
                yield {**payload, "groups": chunk}
            chunk = []
        if (
            len(json.dumps({**payload, "groups": [group]}, ensure_ascii=False).encode())
            <= 36000
        ):
            chunk.append(group)
    if chunk:
        yield {**payload, "groups": chunk}


def build_report(scan, view, mode, config):
    started = monotonic()
    payload = view["payload"]
    answers = {}
    attempted = set()
    warnings = []
    calls = 0
    groups = view["groups"]
    if mode == "gemini" and groups:
        if not config["GEMINI_API_KEY"]:
            warnings.append("configuration")
        elif not slots.acquire(blocking=False):
            raise InputError("busy", 429)
        else:
            try:
                for batch in batches(payload):
                    if calls >= 4 or monotonic() - started > 200:
                        warnings.append("batch_limit")
                        break
                    calls += 1
                    attempted.update(g["group_id"] for g in batch["groups"])
                    result = gemini.analyze(
                        batch, config["GEMINI_API_KEY"], config["GEMINI_MODEL"]
                    )
                    answers.update({g["group_id"]: g for g in result["groups"]})
            except gemini.ProviderFailure as exc:
                warnings.append(exc.code)
            finally:
                slots.release()
            if len(answers) < len(groups) and not warnings:
                warnings.append("oversized_group")
    status = (
        "empty"
        if not groups
        else "local"
        if mode == "local"
        else "complete"
        if len(answers) == len(groups)
        else "partial"
        if answers
        else "unavailable"
    )
    counts = Counter()
    for group, source, prepared in zip(
        groups, scan["groups"], payload["groups"], strict=True
    ):
        gid = group["group_id"]
        counts[group["severity"]] += 1
        mapping = {}
        for member, original, entry in zip(
            group["members"], source["finding_ids"], prepared["members"], strict=True
        ):
            mapping[member["id"]] = original
            member["finding_id"] = original
            member["evidence_status"] = (
                entry["evidence_status"]
                if gid in attempted
                else ("missing" if member["missing"] else "withheld")
            )
        analysis = answers.get(gid)
        group["analysis"] = analysis
        if analysis:
            analysis["source_evidence_ids"] = [
                mapping[i] for i in analysis["evidence_finding_ids"]
            ]
    severity = {
        "info": "معلومات",
        "low": "منخفضة",
        "medium": "متوسطة",
        "high": "عالية",
        "critical": "حرجة",
    }
    summary = (
        f"وردت {view['findings']} ملاحظة في {len(groups)} مجموعات. أعلى درجة خطورة أبلغت عنها الأداة هي «{severity[groups[0]['severity']]}». عدد الملاحظات بلا دليل في المصدر {view['missing']}."
        if groups
        else "لا توجد ملاحظات في هذا التقرير. لا يمكن استنتاج سلامة النظام من تقرير فارغ."
    )
    return dict(
        version="2.0",
        request_id=secrets.token_hex(12),
        scan_id=scan["scan_id"],
        generated_at=datetime.now(timezone.utc).isoformat(),
        status=status,
        warnings=warnings,
        executive_summary=summary,
        score=view["score"],
        grade=view["grade"],
        findings=view["findings"],
        group_count=len(groups),
        missing=view["missing"],
        severity_counts=dict(counts),
        groups=groups,
        ai=dict(
            model=config["GEMINI_MODEL"] if calls else None,
            attempts=calls,
            validated_groups=len(answers),
            mode=mode,
        ),
        elapsed_ms=round((monotonic() - started) * 1000),
    )


def create_app(config=None):
    app = Flask(__name__)
    app.logger.setLevel("INFO")
    app.config.update(
        MAX_CONTENT_LENGTH=1024 * 1024,
        MAX_FORM_PARTS=4,
        BACKEND_TOKEN=os.getenv("BACKEND_TOKEN", "").strip(),
        ALLOW_API_EXCERPTS=os.getenv("ALLOW_API_EXCERPTS") == "1",
        SERVICE_ONLY=os.getenv("SERVICE_ONLY") == "1",
        TRUSTED_HOSTS=["localhost", "127.0.0.1", "[::1]"],
        GEMINI_API_KEY=os.getenv("GEMINI_API_KEY", "").strip(),
        GEMINI_MODEL=os.getenv("GEMINI_MODEL", "").strip() or gemini.DEFAULT_MODEL,
    )
    if config:
        app.config.update(config)
    app.json.ensure_ascii = False

    @app.before_request
    def same_origin():
        if app.config["SERVICE_ONLY"] and request.path not in (
            "/health",
            "/api/v2/analyze",
        ):
            raise InputError("disabled", 404)
        origin = request.headers.get("Origin")
        if (
            request.method == "POST"
            and origin
            and origin != request.host_url.rstrip("/")
        ):
            raise InputError("origin", 403)

    @app.after_request
    def protect(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        return response

    @app.errorhandler(InputError)
    @app.errorhandler(gemini.ProviderFailure)
    def known_error(error):
        return jsonify(error=error.code), error.status

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error="size" if error.code == 413 else "request"), error.code

    @app.post("/api/v2/analyze")
    def analyze_v2():
        token = app.config["BACKEND_TOKEN"]
        if len(token) < 32 or not token.isascii():
            raise InputError("backend_token_not_configured", 503)
        if not secrets.compare_digest(
            request.headers.get("Authorization", "").encode(),
            ("Bearer " + token).encode(),
        ):
            raise InputError("unauthorized", 401)
        mode = request.args.get("mode", "gemini")
        flag = request.args.get("excerpts", "0")
        if (
            mode not in ("local", "gemini")
            or flag not in ("0", "1")
            or any(
                k not in ("mode", "excerpts") or len(request.args.getlist(k)) != 1
                for k in request.args
            )
        ):
            raise InputError("options")
        if flag == "1" and (not app.config["ALLOW_API_EXCERPTS"] or mode == "local"):
            raise InputError("excerpts_disabled", 403)
        scan = read_report()
        view = preview(scan, flag == "1")
        report = build_report(scan, view, mode, app.config)
        app.logger.info(
            json.dumps(
                {
                    k: report[k]
                    for k in (
                        "request_id",
                        "status",
                        "warnings",
                        "elapsed_ms",
                        "group_count",
                    )
                }
            )
        )
        return jsonify(
            report=report, dashboard_html=render_template("report.html", r=report)
        )

    @app.route("/")
    def home():
        return render_template("web.html")

    @app.route("/health", methods=["GET"])
    def health():
        return jsonify(
            status="ok",
            configured=bool(app.config["GEMINI_API_KEY"]),
            model=app.config["GEMINI_MODEL"],
        )

    @app.route("/sample", methods=["GET"])
    def sample():
        return jsonify(
            json.loads((ROOT / "examples/sample.json").read_text(encoding="utf-8"))
        )

    @app.route("/preview", methods=["POST"])
    def local():
        return jsonify(preview(read_report(), request.args.get("excerpts") == "1"))

    @app.route("/analyze", methods=["POST"])
    @app.route("/predict", methods=["POST"])
    def predict():
        view = preview(read_report(), request.args.get("excerpts") == "1")
        if not view["groups"]:
            raise InputError("empty", 422)
        if not view["fits"]:
            raise InputError("budget", 413)
        if request.headers.get("X-Report-Preview") != view["preview_id"]:
            raise InputError("preview", 409)
        if not slots.acquire(blocking=False):
            raise InputError("busy", 429)
        try:
            analysis = gemini.analyze(
                view["payload"],
                app.config["GEMINI_API_KEY"],
                app.config["GEMINI_MODEL"],
            )
        finally:
            slots.release()
        return jsonify(
            analysis=analysis,
            model=app.config["GEMINI_MODEL"],
            preview_id=view["preview_id"],
        )

    return app


app = create_app()
if __name__ == "__main__":
    from waitress import serve

    print("SecReport AI  http://127.0.0.1:5055", flush=True)
    serve(
        app,
        host="127.0.0.1",
        port=5055,
        max_request_body_size=1100000,
        threads=6,
        channel_timeout=600,
    )
