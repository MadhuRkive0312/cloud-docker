from flask import Flask, render_template, send_from_directory
from pathlib import Path
import json

app = Flask(__name__)
ROOT = Path(__file__).resolve().parent

def read_alerts():
    p = Path("/var/log/falco/events.json")
    rows = []
    try:
        for line in p.read_text(errors="replace").splitlines()[-300:]:
            try:
                e = json.loads(line)
                if e.get("rule", "").startswith("CG "):
                    f = e.get("output_fields") or {}
                    rows.append({
                        "time": e.get("time", ""),
                        "rule": e.get("rule", ""),
                        "priority": e.get("priority", ""),
                        "container": f.get("container.name", "N/A"),
                        "output": e.get("output", "")
                    })
            except Exception:
                pass
    except Exception:
        pass
    return rows[::-1]


def read_trivy():
    folder = ROOT / "trivy/reports/build-gate"
    rows = []

    for filename in [
        "cg-postgres_16-alpine-hardened.json",
        "cg-web_latest.json",
        "cg-worker_latest.json",
        "kalilinux_kali-rolling_latest.json"
    ]:
        path = folder / filename
        if not path.exists():
            continue

        try:
            data = json.loads(path.read_text(errors="replace"))
            critical = high = secrets = 0

            for result in data.get("Results", []):
                for vuln in result.get("Vulnerabilities") or []:
                    severity = vuln.get("Severity", "").upper()
                    if severity == "CRITICAL":
                        critical += 1
                    elif severity == "HIGH":
                        high += 1

                secrets += len(result.get("Secrets") or [])

            rows.append({
                "image": filename.removesuffix(".json"),
                "critical": critical,
                "high": high,
                "secrets": secrets
            })
        except Exception as exc:
            rows.append({
                "image": filename,
                "critical": "-",
                "high": "-",
                "secrets": str(exc)
            })

    return rows


@app.route("/")
def index():
    reports = sorted(
        Path(ROOT / "forensics/reports").glob("*-incident-report.html"),
        key=lambda p: p.stat().st_mtime, reverse=True
    )
    cis = []
    for name in ["cis-before.txt", "cis-after.txt"]:
        p = ROOT / "trivy/reports" / name
        if p.exists():
            cis.append((name, p.read_text(errors="replace")[-3000:]))
    return render_template(
        "dashboard.html",
        alerts=read_alerts(),
        reports=reports,
        cis=cis,
        trivy=read_trivy()
    )


@app.route("/reports/<path:filename>")
def serve_report(filename):
    return send_from_directory(ROOT / "forensics/reports", filename)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
