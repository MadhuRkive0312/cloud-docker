import sys, json, hashlib
from pathlib import Path
from datetime import datetime, timezone
from jinja2 import Template

ROOT = Path("/mnt/c/ContainerGuard")
EVIDENCE = ROOT / "forensics/evidence"
REPORTS = ROOT / "forensics/reports"

cases = sorted(
    [p for p in EVIDENCE.iterdir() if p.is_dir()],
    key=lambda p: p.stat().st_mtime
)
if not cases:
    raise SystemExit("No forensic cases found.")

case = cases[-1]
if len(sys.argv) > 1 and sys.argv[1] != "latest":
    case = EVIDENCE / sys.argv[1]

metadata = {}
meta_file = case / "case-metadata.txt"
if meta_file.exists():
    for line in meta_file.read_text(errors="replace").splitlines():
        if ": " in line:
            k, v = line.split(": ", 1)
            metadata[k] = v

artifacts = []
for file in sorted(case.iterdir()):
    if file.is_file() and file.name != "SHA256SUMS":
        digest = hashlib.sha256(file.read_bytes()).hexdigest()
        artifacts.append({"name": file.name, "sha256": digest})

container = metadata.get("Container", case.name)
rule_log = ROOT / "forensics/watcher.log"
alerts = []
if rule_log.exists():
    alerts = [
        line for line in rule_log.read_text(errors="replace").splitlines()
        if f"container={container} " in line
    ]

template = Template("""<!doctype html>
<html><head><meta charset="utf-8"><title>ContainerGuard Incident Report</title>
<style>
body{font:15px Arial;margin:35px auto;max-width:1000px;padding:0 20px;color:#202833}
h1,h2{color:#17365d}table{border-collapse:collapse;width:100%}
td,th{border:1px solid #ccc;padding:9px;text-align:left;overflow-wrap:anywhere}
th{background:#edf2f7}.tag{background:#e8f3e8;padding:5px 9px}
</style></head><body>
<h1>ContainerGuard Forensic Incident Report</h1>
<p><b>Case:</b> {{ case }}</p>
<p><b>Generated (UTC):</b> {{ generated }}</p>
<h2>1. Incident Summary</h2>
<p>Forensic evidence was collected from container <b>{{ container }}</b>.
This report records the available container metadata, event timeline and
integrity hashes. Validate findings against the original evidence before
making incident conclusions.</p>
<h2>2. Container Identifiers</h2>
<table>{% for k,v in metadata.items() %}
<tr><th>{{ k }}</th><td>{{ v }}</td></tr>{% endfor %}</table>
<h2>3. Alert Timeline</h2>
{% if alerts %}<ul>{% for a in alerts %}<li>{{ a }}</li>{% endfor %}</ul>
{% else %}<p>No matching watcher alert was recorded for this case.</p>{% endif %}
<h2>4. Evidence Artifacts and SHA-256</h2>
<table><tr><th>Artifact</th><th>SHA-256</th></tr>
{% for a in artifacts %}<tr><td>{{ a.name }}</td><td>{{ a.sha256 }}</td></tr>{% endfor %}
</table>
<h2>5. Indicators and Observations</h2>
<ul>
<li>Container name: {{ container }}</li>
<li>Container ID: {{ metadata.get("Container ID","Unavailable") }}</li>
<li>Image ID: {{ metadata.get("Image ID","Unavailable") }}</li>
<li>Image inspection status: {{ metadata.get("Image Inspection Status","Unavailable") }}</li>
</ul>
<h2>6. Recommended Response</h2>
<ol><li>Preserve the original archive and its SHA-256 value.</li>
<li>Validate the alert and correlate it with application and host logs.</li>
<li>Isolate the affected container if compromise is confirmed.</li>
<li>Inspect suspicious processes, filesystem changes and network activity.</li>
<li>Rebuild from a trusted image and rotate potentially exposed credentials.</li></ol>
<p><b>Integrity note:</b> Artifact hashes are calculated from the files present
when this report is generated. Verify the archive separately using SHA-256.</p>
</body></html>""")

REPORTS.mkdir(parents=True, exist_ok=True)
out = REPORTS / f"{case.name}-incident-report.html"
out.write_text(template.render(
    case=case.name,
    generated=datetime.now(timezone.utc).isoformat(),
    container=container,
    metadata=metadata,
    alerts=alerts,
    artifacts=artifacts
))
print("Incident report:", out)
