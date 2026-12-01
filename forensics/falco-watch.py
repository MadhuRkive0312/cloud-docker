import json
import subprocess
import time
from pathlib import Path
from datetime import datetime, timezone

LOG = Path("/var/log/falco/events.json")
SCRIPT = Path("/mnt/c/ContainerGuard/forensics/capture-container.sh")
REPORT = Path("/mnt/c/ContainerGuard/forensics/generate-report.py")
STATE = Path("/mnt/c/ContainerGuard/forensics/watcher.log")

print("ContainerGuard Falco listener started.", flush=True)
print("Waiting for new Falco alerts...", flush=True)

with LOG.open("r") as f:
    f.seek(0, 2)
    while True:
        line = f.readline()
        if not line:
            time.sleep(0.25)
            continue

        try:
            event = json.loads(line)
            rule = event.get("rule", "")
            fields = event.get("output_fields") or {}
            name = fields.get("container.name")
            container_id = fields.get("container.id")

            if not rule.startswith("CG "):
                continue

            # Always resolve the canonical Docker name from the container ID.
            # Falco on Docker Desktop may prepend an ID to container.name.
            if container_id:
                lookup = subprocess.run(
                    ["docker", "inspect", "--format", "{{.Name}}", container_id],
                    capture_output=True, text=True
                )
                if lookup.returncode == 0:
                    name = lookup.stdout.strip().lstrip("/")

            if not name or not name.startswith("cg-"):
                continue

            message = (
                f"{datetime.now(timezone.utc).isoformat()} "
                f"rule={rule} container={name} id={container_id}"
            )
            print("[ALERT] " + message, flush=True)
            with STATE.open("a") as log:
                log.write(message + "\n")

            result = subprocess.run(
                ["bash", str(SCRIPT), name],
                capture_output=True, text=True
            )
            print(result.stdout, flush=True)
            if result.returncode != 0:
                print("[CAPTURE ERROR]", result.stderr, flush=True)
                continue

            subprocess.run(
                ["python3", str(REPORT), "latest"],
                check=False
            )

        except Exception as e:
            print("[LISTENER ERROR]", str(e), flush=True)
