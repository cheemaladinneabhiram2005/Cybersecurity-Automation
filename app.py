import hashlib
import json
import os
import socket
import ipaddress
import secrets
import shutil
import smtplib
import ssl
import subprocess
from email.message import EmailMessage
from datetime import datetime
from pathlib import Path

from flask import (
    Flask, Response, abort, flash, jsonify, redirect, render_template, request,
    send_file, session, url_for
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from database import Database
from scanners.network_scanner import discover_hosts
from scanners.port_scanner import parse_ports, scan_ports, scan_ports_with_progress, validate_target
from scanners.nmap_scanner import run_nmap
from security.analyzers import analyze_password, analyze_text_log, hash_file
from security.vulnerability import analyze_exposure
from threat_intelligence.indicators import assess_indicator


BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

app = Flask(__name__)
secret_key = os.getenv("SECRET_KEY")
if not secret_key:
    if os.getenv("FLASK_DEBUG") != "1":
        raise RuntimeError("Set SECRET_KEY before starting the application.")
    secret_key = secrets.token_hex(32)
app.config["SECRET_KEY"] = secret_key
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
app.config["UPLOAD_FOLDER"] = str(UPLOAD_DIR)
app.config["DATABASE_URL"] = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'cyber_security.db'}")
database = Database(app.config["DATABASE_URL"])


@app.context_processor
def inject_user():
    if session.get("user_id"):
        user = database.get_user(session["user_id"])
        return {"current_user": user}
    return {"current_user": None}


def login_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        user = database.get_user(session["user_id"])
        if not user or user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


@app.before_request
def initialize_database():
    database.initialize()


@app.route("/")
@login_required
def index():
    stats = database.get_dashboard_stats(session["user_id"])
    history = database.list_history(user_id=session["user_id"], limit=8)
    return render_template("dashboard.html", stats=stats, history=history)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not username or not email or not password:
            flash("All fields are required.", "error")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        elif database.get_user_by_email(email):
            flash("An account already uses that email.", "error")
        else:
            role = "admin" if database.count_users() == 0 else "user"
            user_id = database.create_user(username, email, generate_password_hash(password), role)
            database.add_audit_log(user_id, "registration", "User registered")
            flash("Registration complete. Please sign in.", "success")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = database.get_user_by_email(email)
        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid email or password.", "error")
        else:
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            database.add_audit_log(user["id"], "login", "User signed in")
            return redirect(request.args.get("next") or url_for("index"))
    return render_template("login.html")


@app.route("/logout")
def logout():
    user_id = session.get("user_id")
    if user_id:
        database.add_audit_log(user_id, "logout", "User signed out")
    session.clear()
    return redirect(url_for("login"))


@app.route("/ports", methods=["GET", "POST"])
@login_required
def ports():
    result = None
    target = ""
    if request.method == "POST":
        target = request.form.get("target", "").strip()
        ports = request.form.get("ports", "22,80,443")
        if not target:
            flash("Target is required.", "error")
        else:
            try:
                result = scan_ports(target, ports)
                database.record_history(session["user_id"], "Port Scan", target,
                                        f"{sum(1 for item in result if item['open'])} open ports")
            except ValueError as exc:
                flash(str(exc), "error")
    return render_template("ports.html", target=target, result=result)


@app.route("/ports/stream", methods=["POST"])
@login_required
def port_scan_stream():
    target = request.form.get("target", "").strip()
    port_expression = request.form.get("ports", "22,80,443")
    if not target:
        return jsonify(error="Target is required."), 400

    try:
        validate_target(target)
        parse_ports(port_expression)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    user_id = session["user_id"]

    def generate():
        results = []
        try:
            for completed, total, result in scan_ports_with_progress(target, port_expression):
                results.append(result)
                yield json.dumps({
                    "type": "progress",
                    "completed": completed,
                    "total": total,
                    "result": result,
                }) + "\n"
        except OSError as exc:
            yield json.dumps({"type": "error", "message": str(exc)}) + "\n"
            return

        database.record_history(
            user_id,
            "Port Scan",
            target,
            f"{sum(1 for item in results if item['open'])} open ports",
        )
        yield json.dumps({
            "type": "complete",
            "open_ports": sum(1 for item in results if item["open"]),
        }) + "\n"

    return Response(
        generate(),
        mimetype="application/x-ndjson",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.route("/network", methods=["GET", "POST"])
@login_required
def network():
    result = None
    cidr = ""
    if request.method == "POST":
        cidr = request.form.get("cidr", "").strip()
        if not cidr:
            flash("Network CIDR is required.", "error")
        else:
            try:
                result = discover_hosts(cidr)
                database.record_history(session["user_id"], "Network Discovery", cidr,
                                        f"{len(result)} hosts discovered")
            except ValueError as exc:
                flash(str(exc), "error")
    return render_template("network.html", cidr=cidr, result=result)


@app.route("/password", methods=["GET", "POST"])
@login_required
def password():
    result = None
    password_value = ""
    if request.method == "POST":
        password_value = request.form.get("password", "")
        result = analyze_password(password_value)
        database.record_history(session["user_id"], "Password Check", "Local input",
                                f"Score {result['score']}/100")
    return render_template("password.html", result=result)


@app.route("/logs", methods=["GET", "POST"])
@login_required
def logs():
    result = None
    log_text = ""
    if request.method == "POST":
        log_text = request.form.get("log_text", "")
        uploaded = request.files.get("log_file")
        if uploaded and uploaded.filename:
            log_text = uploaded.read().decode("utf-8", errors="replace")
        result = analyze_text_log(log_text)
        database.record_history(session["user_id"], "Log Analysis", "Log text/file",
                                f"{len(result['findings'])} findings")
    return render_template("logs.html", log_text=log_text, result=result)


@app.route("/integrity", methods=["GET", "POST"])
@login_required
def integrity():
    result = None
    if request.method == "POST":
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            flash("Choose a file.", "error")
        else:
            filename = secure_filename(uploaded.filename)
            path = UPLOAD_DIR / filename
            uploaded.save(path)
            result = hash_file(path)
            path.unlink(missing_ok=True)
            database.record_history(session["user_id"], "File Integrity", filename,
                                    "Hashes generated")
    return render_template("integrity.html", result=result)


@app.route("/threat", methods=["GET", "POST"])
@login_required
def threat():
    result = None
    indicator = ""
    if request.method == "POST":
        indicator = request.form.get("indicator", "").strip()
        if indicator:
            result = assess_indicator(indicator)
            database.record_history(session["user_id"], "Threat Lookup", indicator,
                                    f"Risk {result['risk']}")
        else:
            flash("Indicator is required.", "error")
    return render_template("threat.html", indicator=indicator, result=result)


@app.route("/nmap", methods=["GET", "POST"])
@login_required
def nmap():
    result = None
    target = ""
    scan_type = "quick"
    if request.method == "POST":
        target = request.form.get("target", "").strip()
        scan_type = request.form.get("scan_type", "quick")
        try:
            result = run_nmap(target, scan_type)
            database.record_history(session["user_id"], "Nmap Scan", target,
                                    f"{len(result['findings'])} open findings")
        except (ValueError, subprocess.TimeoutExpired) as exc:
            flash(str(exc), "error")
    return render_template("nmap.html", target=target, scan_type=scan_type, result=result)


@app.route("/vulnerability", methods=["GET", "POST"])
@login_required
def vulnerability():
    result = None
    target = ""
    ports = ""
    if request.method == "POST":
        target = request.form.get("target", "").strip()
        ports = request.form.get("ports", "22,80,443")
        if not target:
            flash("Target is required.", "error")
        else:
            try:
                port_results = scan_ports(target, ports)
                result = analyze_exposure(port_results)
                database.record_history(session["user_id"], "Exposure Analysis", target,
                                        f"{len(result['findings'])} heuristic findings")
            except ValueError as exc:
                flash(str(exc), "error")
    return render_template("vulnerability.html", target=target, ports=ports, result=result)


@app.route("/notifications")
@login_required
def notifications():
    records = database.list_notifications(session["user_id"])
    return render_template("notifications.html", records=records)


@app.route("/email-alert", methods=["GET", "POST"])
@login_required
def email_alert():
    sent = False
    if request.method == "POST":
        recipient = request.form.get("recipient", "").strip()
        message = request.form.get("message", "").strip()
        smtp_host = os.getenv("SMTP_HOST")
        smtp_port = int(os.getenv("SMTP_PORT", "587"))
        smtp_user = os.getenv("SMTP_USER")
        smtp_password = os.getenv("SMTP_PASSWORD")
        if not recipient or not message:
            flash("Recipient and message are required.", "error")
        elif not smtp_host or not smtp_user or not smtp_password:
            flash("Configure SMTP_HOST, SMTP_USER, SMTP_PASSWORD to send email.", "error")
        else:
            try:
                email = EmailMessage()
                email["Subject"] = "Cyber Security Automation Alert"
                email["From"] = smtp_user
                email["To"] = recipient
                email.set_content(message)
                context = ssl.create_default_context()
                with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as smtp:
                    smtp.starttls(context=context)
                    smtp.login(smtp_user, smtp_password)
                    smtp.send_message(email)
                sent = True
                database.add_notification(session["user_id"], "Email alert sent", f"Alert delivered to {recipient}")
                flash("Email alert sent.", "success")
            except (smtplib.SMTPException, OSError) as exc:
                flash(f"Email alert failed: {exc}", "error")
    return render_template("email_alert.html", sent=sent)


@app.route("/settings", methods=["GET", "POST"])
@admin_required
def settings():
    if request.method == "POST":
        database.set_setting("organization_name", request.form.get("organization_name", "").strip())
        database.set_setting("dashboard_theme", request.form.get("dashboard_theme", "light"))
        database.add_audit_log(session["user_id"], "settings-change", "Application settings updated")
        flash("Settings saved.", "success")
    return render_template("settings.html",
                           organization_name=database.get_setting("organization_name", "Cyber Security Team"),
                           dashboard_theme=database.get_setting("dashboard_theme", "light"))


@app.route("/billing")
@login_required
def billing():
    return render_template("billing.html")


@app.route("/billing/demo-callback", methods=["POST"])
@login_required
def billing_demo_callback():
    plan = request.form.get("plan", "Demo")
    database.add_notification(session["user_id"], "Demo payment callback", f"{plan} plan activated for demonstration only.")
    flash("Demo payment callback processed. No charge was made.", "success")
    return redirect(url_for("billing"))


@app.route("/admin/backup")
@admin_required
def backup():
    if database.is_postgres:
        flash("PostgreSQL backups must be created through the database provider.", "error")
        return redirect(url_for("admin"))
    timestamp = datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    output = BASE_DIR / f"backup-{timestamp}.db"
    if database.sqlite_path == ":memory:":
        abort(404)
    shutil.copy2(database.sqlite_path, output)
    return send_file(output, as_attachment=True,
                     download_name=f"cyber-security-backup-{timestamp}.db")


@app.route("/history")
@login_required
def history():
    records = database.list_history(session["user_id"])
    return render_template("history.html", records=records)


@app.route("/admin")
@admin_required
def admin():
    return render_template("admin.html", users=database.list_users(),
                           audit_logs=database.list_audit_logs())


@app.route("/admin/user/<int:user_id>/role", methods=["POST"])
@admin_required
def update_role(user_id):
    role = request.form.get("role")
    if role not in ("admin", "analyst", "user"):
        abort(400)
    if user_id == session["user_id"] and role != "admin":
        flash("You cannot remove your own admin role.", "error")
    else:
        database.update_user_role(user_id, role)
        database.add_audit_log(session["user_id"], "role-change",
                               f"Changed user {user_id} to {role}")
        flash("User role updated.", "success")
    return redirect(url_for("admin"))


@app.route("/report")
@login_required
def report():
    records = database.list_history(session["user_id"])
    output = BASE_DIR / f"report-{session['user_id']}.pdf"
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.pdfgen import canvas

        pdf = canvas.Canvas(str(output), pagesize=letter)
        pdf.setTitle("Cyber Security Scan Report")
        pdf.drawString(50, 750, "Cyber Security Automation - Scan Report")
        pdf.drawString(50, 730, f"Generated: {datetime.utcnow().isoformat(timespec='seconds')} UTC")
        y = 700
        for record in records[:40]:
            line = f"{record['created_at']} | {record['tool']} | {record['target']} | {record['summary']}"
            pdf.drawString(50, y, line[:100])
            y -= 20
            if y < 50:
                pdf.showPage()
                y = 750
        pdf.save()
    except ImportError:
        output = BASE_DIR / f"report-{session['user_id']}.txt"
        output.write_text(
            "Cyber Security Automation - Scan Report\n\n" +
            "\n".join(f"{r['created_at']} | {r['tool']} | {r['target']} | {r['summary']}" for r in records),
            encoding="utf-8"
        )
    return send_file(output, as_attachment=True)


@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html", code=403, message="Access forbidden"), 403


@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404, message="Page not found"), 404


if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"),
            port=int(os.getenv("PORT", 5000)),
            debug=os.getenv("FLASK_DEBUG") == "1")
