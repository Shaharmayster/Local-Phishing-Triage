from __future__ import annotations

import os
from pathlib import Path
import secrets

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.utils import secure_filename

from phishing_engine import DEFAULT_HEURISTICS, scan_email_text
from sample_pack import SAMPLE_PACK
from storage import (
    TRIAGE_STATUSES,
    add_case_event,
    add_policy_rule,
    add_tag_to_case,
    compare_cases,
    connect_db,
    create_scan,
    dashboard_snapshot,
    delete_policy_rule,
    executive_csv,
    false_positive_cases,
    get_heuristic_weights,
    get_policy_rule_objects,
    get_scan,
    heuristic_rows,
    init_db,
    ioc_pivot_cases,
    list_all_tags,
    list_policy_rules,
    list_scans,
    remove_tag_from_case,
    scan_exists,
    suppression_audit,
    update_heuristic_weights,
    update_triage,
)

SEVERITY_OPTIONS = ["Low", "Medium", "High", "Critical"]
ALLOWED_FILE_EXTENSIONS = {".txt"}
HEURISTIC_LABELS = {
    "BLOCKLIST_MATCH": "Blocklist match",
    "IP_IN_URL": "IP address in URL",
    "MALFORMED_URL": "Malformed URL",
    "SPOOFED_SENDER": "Spoofed sender",
    "SPOOFED_URL_DOMAIN": "Spoof-like URL domain",
    "SUSPICIOUS_TLD": "Suspicious TLD",
    "URGENT_LANGUAGE_CAP": "Urgent language cap",
    "URGENT_LANGUAGE_PER_HIT": "Urgent language per hit",
}


def create_app(test_config: dict[str, object] | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("FLASK_SECRET_KEY", "local-only-development-key"),
        MAX_CONTENT_LENGTH=256 * 1024,
        DATABASE=os.environ.get(
            "PHISHING_DETECTOR_DB",
            str(Path(app.instance_path) / "phishing_detector.db"),
        ),
    )

    if test_config:
        app.config.update(test_config)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    def get_db():
        if "db" not in g:
            g.db = connect_db(app.config["DATABASE"])
        return g.db

    @app.teardown_appcontext
    def close_db(exception: BaseException | None) -> None:
        db = g.pop("db", None)
        if db is not None:
            db.close()

    with app.app_context():
        init_db(get_db())

    def generate_csrf_token() -> str:
        token = session.get("_csrf_token")
        if token is None:
            token = secrets.token_hex(16)
            session["_csrf_token"] = token
        return token

    def require_csrf() -> None:
        token = request.form.get("csrf_token", "")
        if request.method == "POST" and token != session.get("_csrf_token"):
            abort(400, description="CSRF token validation failed.")

    def allowed_filename(filename: str) -> bool:
        suffix = Path(filename.lower()).suffix
        return suffix in ALLOWED_FILE_EXTENSIONS

    def severity_class(value: str) -> str:
        return value.lower().replace(" ", "-")

    def fetch_case_or_404(scan_id: int) -> dict[str, object]:
        case = get_scan(get_db(), scan_id)
        if case is None:
            abort(404)
        return case

    def current_heuristics() -> dict[str, int]:
        return get_heuristic_weights(get_db())

    @app.before_request
    def protect_forms() -> None:
        if request.method == "POST":
            require_csrf()

    @app.after_request
    def set_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self'; "
            "script-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def inject_template_context() -> dict[str, object]:
        return {
            "csrf_token": generate_csrf_token,
            "triage_statuses": TRIAGE_STATUSES,
            "severity_options": SEVERITY_OPTIONS,
            "severity_class": severity_class,
            "all_tags": list_all_tags(get_db()),
        }

    @app.errorhandler(400)
    def bad_request(error):
        return render_template(
            "error.html",
            title="Bad request",
            message=getattr(error, "description", "The request could not be processed."),
            status_code=400,
        ), 400

    @app.errorhandler(404)
    def not_found(error):
        return render_template(
            "error.html",
            title="Case not found",
            message="The requested resource does not exist in the local case store.",
            status_code=404,
        ), 404

    @app.errorhandler(413)
    def payload_too_large(error):
        flash("Uploaded file exceeds the 256 KB limit.", "danger")
        return redirect(url_for("index"))

    @app.route("/", methods=["GET"])
    def index():
        recent_cases = list_scans(get_db(), limit=6)
        return render_template("scan.html", recent_cases=recent_cases, sample_pack=SAMPLE_PACK)

    @app.route("/scan", methods=["POST"])
    def scan_email():
        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            flash("Select a .txt file before scanning.", "danger")
            return redirect(url_for("index"))

        safe_filename = secure_filename(uploaded.filename) or "uploaded_email.txt"
        if not allowed_filename(safe_filename):
            flash("Only .txt files are accepted.", "danger")
            return redirect(url_for("index"))

        text = uploaded.read().decode("utf-8", errors="ignore")
        if not text.strip():
            flash("The uploaded file is empty.", "danger")
            return redirect(url_for("index"))

        result = scan_email_text(
            text,
            filename=safe_filename,
            policy_rules=get_policy_rule_objects(get_db()),
            heuristic_weights=current_heuristics(),
        )
        scan_id = create_scan(get_db(), result)
        flash(
            f"Scan completed: {result.severity} risk with score {result.score}/100.",
            "success",
        )
        return redirect(url_for("case_detail", scan_id=scan_id))

    @app.route("/cases", methods=["GET"])
    def cases():
        severity = request.args.get("severity") or None
        status = request.args.get("status") or None
        tag = request.args.get("tag") or None
        if severity not in SEVERITY_OPTIONS:
            severity = None
        if status not in TRIAGE_STATUSES:
            status = None
        return render_template(
            "cases.html",
            cases=list_scans(get_db(), severity=severity, status=status, tag=tag),
            selected_severity=severity,
            selected_status=status,
            selected_tag=tag,
        )

    @app.route("/cases/false-positives", methods=["GET"])
    def false_positive_queue():
        return render_template(
            "false_positives.html",
            cases=false_positive_cases(get_db()),
        )

    @app.route("/cases/<int:scan_id>", methods=["GET"])
    def case_detail(scan_id: int):
        return render_template(
            "case_detail.html",
            case=fetch_case_or_404(scan_id),
            compare_candidates=list_scans(get_db(), limit=50),
        )

    @app.route("/cases/<int:scan_id>/triage", methods=["POST"])
    def case_triage(scan_id: int):
        fetch_case_or_404(scan_id)
        status = request.form.get("triage_status", "")
        note = request.form.get("triage_note", "").strip()[:1000]
        if status not in TRIAGE_STATUSES:
            flash("Select a valid triage status.", "danger")
            return redirect(url_for("case_detail", scan_id=scan_id))
        update_triage(get_db(), scan_id, status, note)
        flash("Triage state updated.", "success")
        return redirect(url_for("case_detail", scan_id=scan_id))

    @app.route("/cases/<int:scan_id>/tags", methods=["POST"])
    def case_add_tag(scan_id: int):
        fetch_case_or_404(scan_id)
        tag_name = request.form.get("tag_name", "").strip()
        if not tag_name:
            flash("Tag name is required.", "danger")
            return redirect(url_for("case_detail", scan_id=scan_id))
        result = add_tag_to_case(get_db(), scan_id, tag_name)
        if result["created"]:
            flash("Tag added to case.", "success")
        else:
            flash("That tag is already attached to the case.", "danger")
        return redirect(url_for("case_detail", scan_id=scan_id))

    @app.route("/cases/<int:scan_id>/tags/<int:tag_id>/delete", methods=["POST"])
    def case_remove_tag(scan_id: int, tag_id: int):
        fetch_case_or_404(scan_id)
        if remove_tag_from_case(get_db(), scan_id, tag_id):
            flash("Tag removed from case.", "success")
        else:
            flash("That tag was not attached to the case.", "danger")
        return redirect(url_for("case_detail", scan_id=scan_id))

    @app.route("/dashboard", methods=["GET"])
    def dashboard():
        return render_template(
            "dashboard.html",
            snapshot=dashboard_snapshot(get_db()),
            recent_cases=list_scans(get_db(), limit=8),
        )

    @app.route("/policy", methods=["GET", "POST"])
    def policy():
        if request.method == "POST":
            kind = request.form.get("kind", "").lower()
            match_type = request.form.get("match_type", "").lower()
            value = request.form.get("value", "").strip().lower()
            note = request.form.get("note", "").strip()

            if kind not in {"allow", "block"} or match_type not in {"exact", "suffix"}:
                flash("Policy rule kind and match type are required.", "danger")
                return redirect(url_for("policy"))
            if not value:
                flash("Policy rule value is required.", "danger")
                return redirect(url_for("policy"))

            add_policy_rule(get_db(), kind, match_type, value, note)
            flash("Policy rule added.", "success")
            return redirect(url_for("policy"))

        rules = list_policy_rules(get_db())
        allow_rules = [rule for rule in rules if rule["kind"] == "allow"]
        block_rules = [rule for rule in rules if rule["kind"] == "block"]
        return render_template(
            "policy.html",
            allow_rules=allow_rules,
            block_rules=block_rules,
        )

    @app.route("/policy/<int:rule_id>/delete", methods=["POST"])
    def delete_policy(rule_id: int):
        delete_policy_rule(get_db(), rule_id)
        flash("Policy rule deleted.", "success")
        return redirect(url_for("policy"))

    @app.route("/heuristics", methods=["GET", "POST"])
    def heuristics():
        if request.method == "POST":
            action = request.form.get("action", "save")
            if action == "reset":
                update_heuristic_weights(get_db(), DEFAULT_HEURISTICS)
                flash("Heuristic weights reset to defaults.", "success")
                return redirect(url_for("heuristics"))

            updates: dict[str, int] = {}
            for code in DEFAULT_HEURISTICS:
                raw_value = request.form.get(code, "").strip()
                if raw_value == "":
                    continue
                try:
                    parsed = int(raw_value)
                except ValueError:
                    flash(f"Invalid value for {HEURISTIC_LABELS.get(code, code)}.", "danger")
                    return redirect(url_for("heuristics"))
                if parsed < 0 or parsed > 100:
                    flash(f"Value for {HEURISTIC_LABELS.get(code, code)} must be between 0 and 100.", "danger")
                    return redirect(url_for("heuristics"))
                updates[code] = parsed
            effective = current_heuristics()
            effective.update(updates)
            if effective["URGENT_LANGUAGE_CAP"] < effective["URGENT_LANGUAGE_PER_HIT"]:
                flash("Urgent language cap must be greater than or equal to the per-hit weight.", "danger")
                return redirect(url_for("heuristics"))
            update_heuristic_weights(get_db(), updates)
            flash("Heuristic weights updated.", "success")
            return redirect(url_for("heuristics"))

        rows = heuristic_rows(get_db())
        for row in rows:
            row["label"] = HEURISTIC_LABELS.get(row["code"], row["code"])
            row["default_weight"] = DEFAULT_HEURISTICS[row["code"]]
            row["is_default"] = row["weight"] == row["default_weight"]
        return render_template("heuristics.html", heuristics=rows)

    @app.route("/compare", methods=["GET"])
    def compare():
        left_raw = request.args.get("left")
        right_raw = request.args.get("right")
        comparison = None
        if left_raw and right_raw:
            try:
                left_id = int(left_raw)
                right_id = int(right_raw)
                if left_id != right_id:
                    comparison = compare_cases(get_db(), left_id, right_id)
                else:
                    flash("Choose two different cases for comparison.", "danger")
            except ValueError:
                flash("Comparison requires two valid case identifiers.", "danger")
        return render_template(
            "compare.html",
            comparison=comparison,
            case_options=list_scans(get_db(), limit=100),
            selected_left=left_raw,
            selected_right=right_raw,
        )

    @app.route("/iocs", methods=["GET"])
    def ioc_pivot():
        ioc_type = request.args.get("type", "").strip()
        value = request.args.get("value", "").strip()
        cases = []
        if ioc_type and value:
            cases = ioc_pivot_cases(get_db(), ioc_type, value)
        return render_template(
            "ioc_pivot.html",
            ioc_type=ioc_type,
            value=value,
            cases=cases,
        )

    @app.route("/reports/suppressions", methods=["GET"])
    def suppression_report():
        return render_template(
            "suppression_report.html",
            rows=suppression_audit(get_db()),
        )

    @app.route("/samples", methods=["GET", "POST"])
    def samples():
        if request.method == "POST":
            selected_slug = request.form.get("sample_slug")
            force_duplicates = request.form.get("force_duplicates") == "1"
            rules = get_policy_rule_objects(get_db())
            weights = current_heuristics()
            created = 0
            skipped = 0
            for sample in SAMPLE_PACK:
                if selected_slug and sample["slug"] != selected_slug:
                    continue
                result = scan_email_text(
                    sample["text"],
                    filename=sample["filename"],
                    policy_rules=rules,
                    heuristic_weights=weights,
                )
                if not force_duplicates and scan_exists(get_db(), result.filename or sample["filename"], result.content_sha256):
                    skipped += 1
                    continue
                scan_id = create_scan(get_db(), result, initial_tags=sample["tags"])
                add_case_event(
                    get_db(),
                    scan_id,
                    "sample_loaded",
                    "Sample dataset loaded",
                    sample["title"],
                    {"sample_slug": sample["slug"]},
                )
                get_db().commit()
                created += 1
            flash(
                f"Loaded {created} sample case(s). Skipped {skipped} duplicate sample(s).",
                "success",
            )
            return redirect(url_for("samples"))

        return render_template(
            "samples.html",
            samples=SAMPLE_PACK,
            recent_cases=list_scans(get_db(), limit=8),
        )

    @app.route("/exports/cases.csv", methods=["GET"])
    def export_cases_csv():
        payload = executive_csv(get_db())
        return Response(
            payload,
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=cases_export.csv"},
        )

    @app.route("/cases/<int:scan_id>/export.json", methods=["GET"])
    def case_export(scan_id: int):
        case = fetch_case_or_404(scan_id)
        return jsonify(
            {
                "scan": {
                    "id": case["id"],
                    "created_at": case["created_at"],
                    "updated_at": case["updated_at"],
                    "filename": case["filename"],
                    "sender_domain": case["sender_domain"],
                    "sha256": case["sha256"],
                    "preview": case["preview"],
                    "verdict": case["verdict"],
                    "score": case["score"],
                    "severity": case["severity"],
                    "executive_summary": case["executive_summary"],
                    "tags": case["tags"],
                },
                "findings": case["findings"],
                "iocs": case["iocs"],
                "triage": {
                    "status": case["triage_status"],
                    "note": case["triage_note"],
                },
                "policy_matches": case["policy_matches"],
                "timeline": case["timeline"],
            }
        )

    @app.route("/cases/<int:scan_id>/report", methods=["GET"])
    def case_report(scan_id: int):
        case = fetch_case_or_404(scan_id)
        return render_template("report.html", case=case)

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5003, debug=True)
