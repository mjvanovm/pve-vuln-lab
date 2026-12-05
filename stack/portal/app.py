import subprocess
from flask import Flask, render_template_string, redirect, url_for, request

app = Flask(__name__)

EXTRA_CONTAINERS = ["vuln-mutillidae-db", "vuln-mutillidae-www", "vuln-webgoat"]

APPS = [
    {"id": "vuln-dvwa", "name": "DVWA", "port": 8001, "path": "/login.php", "profile": "core", "stack": "PHP / MySQL", "creds": "admin / password"},
    {"id": "vuln-bwapp", "name": "bWAPP", "port": 8002, "path": "/login.php", "profile": "core", "stack": "PHP / MySQL (100+ flaws)", "creds": "bee / bug (/install.php once)"},
    {"id": "vuln-juiceshop", "name": "OWASP Juice Shop", "port": 8003, "path": "/", "profile": "core", "stack": "Node.js / Angular / SQLite", "creds": "Register or SQLi admin"},
    {"id": "vuln-vampi", "name": "VAmPI", "port": 8004, "path": "/ui/", "profile": "core", "stack": "Python / Flask REST API", "creds": "Swagger: /ui/ | Spec: /openapi.json | Init: /createdb"},
    {"id": "vuln-dvga", "name": "DVGA", "port": 8005, "path": "/", "profile": "core", "stack": "Python / GraphQL", "creds": "GraphiQL interface"},
    {"id": "vuln-webgoat", "name": "WebGoat", "port": 8006, "path": "/WebGoat", "profile": "extra", "stack": "Java / Spring Boot", "creds": "Register local user"},
    {"id": "vuln-webgoat", "name": "WebWolf", "port": 8007, "path": "/WebWolf", "profile": "extra", "stack": "Java / Attacker Helper", "creds": "Same as WebGoat"},
    {"id": "vuln-mutillidae-www", "name": "Mutillidae II", "port": 8008, "path": "/", "profile": "extra", "stack": "LAMP Stack", "creds": "Click Reset DB on 1st load"},
]

def run_docker(args):
    res = subprocess.run(["docker"] + args, capture_output=True, text=True)
    if res.returncode != 0:
        app.logger.error(f"docker {' '.join(args)} failed: {res.stderr.strip()}")
    return res

def get_container_stats():
    res = run_docker(["stats", "--no-stream", "--format", "{{.Name}}|{{.MemUsage}}|{{.MemPerc}}"])
    stats = {}
    for line in res.stdout.strip().splitlines():
        parts = line.split("|")
        if len(parts) == 3:
            stats[parts[0]] = {"mem": parts[1].strip(), "perc": parts[2].strip()}
    return stats

def get_lxc_memory():
    try:
        with open("/sys/fs/cgroup/memory.current") as f:
            used_b = int(f.read().strip())
        with open("/sys/fs/cgroup/memory.max") as f:
            max_raw = f.read().strip()
        used_mb = used_b / (1024 ** 2)
        if max_raw.isdigit():
            max_mb = int(max_raw) / (1024 ** 2)
            pct = (used_b / int(max_raw)) * 100
            return f"{used_mb:.0f} MiB / {max_mb:.0f} MiB ({pct:.1f}%)"
        return f"{used_mb:.0f} MiB"
    except Exception:
        res = subprocess.run(["free", "-m"], capture_output=True, text=True)
        for line in res.stdout.splitlines():
            if line.startswith("Mem:"):
                p = line.split()
                return f"{p[2]} MiB / {p[1]} MiB"
        return "N/A"

HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>PVE Vuln-Apps Lab Portal</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f1117; color: #e2e8f0; max-width: 1050px; margin: 2rem auto; padding: 0 1rem; }
    header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #2d3748; padding-bottom: 1rem; margin-bottom: 1.5rem; flex-wrap: wrap; gap: 1rem; }
    h1 { margin: 0; font-size: 1.4rem; color: #38bdf8; }
    .controls { display: flex; gap: 0.6rem; }
    button { cursor: pointer; border: none; border-radius: 6px; padding: 0.5rem 0.9rem; font-weight: 600; font-size: 0.85rem; }
    .btn-up { background: #10b981; color: #052e16; }
    .btn-down { background: #ef4444; color: #fff; }
    .btn-sm { padding: 0.3rem 0.6rem; font-size: 0.78rem; background: #334155; color: #e2e8f0; }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 1rem; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1rem; display: flex; flex-direction: column; justify-content: space-between; }
    .card.off { opacity: 0.65; }
    .top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem; }
    .badge { font-size: 0.72rem; padding: 0.15rem 0.5rem; border-radius: 999px; font-weight: 700; text-transform: uppercase; }
    .on { background: #065f46; color: #6ee7b7; }
    .stopped { background: #7f1d1d; color: #fca5a5; }
    .meta { font-size: 0.82rem; color: #94a3b8; margin: 0.3rem 0; }
    .ram-pill { display: inline-block; background: #0f172a; border: 1px solid #334155; color: #38bdf8; font-family: monospace; font-size: 0.78rem; padding: 0.15rem 0.45rem; border-radius: 5px; margin-top: 0.25rem; }
    .actions { display: flex; justify-content: space-between; align-items: center; margin-top: 1rem; }
    a.launch { text-decoration: none; background: #38bdf8; color: #0f172a; padding: 0.4rem 0.8rem; border-radius: 6px; font-weight: 700; font-size: 0.85rem; }
    a.launch.disabled { pointer-events: none; background: #475569; color: #94a3b8; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Vuln-Apps Lab Portal</h1>
      <div class="meta">Host: {{ host }} (Isolated Lab) &bull; Active Containers: {{ stats|length }} &bull; LXC RAM: <strong>{{ lxc_ram }}</strong></div>
    </div>
    <div class="controls">
      <form method="post" action="/profile/extra/up"><button class="btn-up" type="submit">+ Start Extra Profile</button></form>
      <form method="post" action="/profile/extra/down"><button class="btn-down" type="submit">- Stop Extra Profile</button></form>
    </div>
  </header>
  <div class="grid">
    {% for app in apps %}
    {% set st = stats.get(app.id) %}
    {% set is_up = st is not none %}
    <div class="card {{ '' if is_up else 'off' }}">
      <div>
        <div class="top">
          <strong>{{ app.name }}</strong>
          <span class="badge {{ 'on' if is_up else 'stopped' }}">{{ 'Running' if is_up else 'Stopped' }}</span>
        </div>
        <div class="meta">Profile: <code>{{ app.profile }}</code> &bull; Port: <code>:{{ app.port }}{{ app.path }}</code></div>
        <div class="meta">Stack: {{ app.stack }}</div>
        <div class="meta">Notes: {{ app.creds }}</div>
        {% if is_up %}
        <div class="ram-pill">RAM: {{ st.mem }} ({{ st.perc }})</div>
        {% endif %}
      </div>
      <div class="actions">
        <a class="launch {{ '' if is_up else 'disabled' }}" href="http://{{ host }}:{{ app.port }}{{ app.path }}" target="_blank">Open App &nearr;</a>
        <form method="post" action="/container/{{ app.id }}/{{ 'stop' if is_up else 'start' }}">
          <button class="btn-sm" type="submit">{{ 'Stop' if is_up else 'Start' }}</button>
        </form>
      </div>
    </div>
    {% endfor %}
  </div>
</body>
</html>
"""

@app.route("/")
def index():
    host = request.host.split(":")[0]
    return render_template_string(HTML, apps=APPS, stats=get_container_stats(), lxc_ram=get_lxc_memory(), host=host)

@app.route("/profile/extra/<action>", methods=["POST"])
def toggle_profile(action):
    if action == "up":
        run_docker(["start"] + EXTRA_CONTAINERS)
    elif action == "down":
        run_docker(["stop"] + list(reversed(EXTRA_CONTAINERS)))
    return redirect(url_for("index"))

@app.route("/container/<name>/<action>", methods=["POST"])
def toggle_container(name, action):
    allowed = {a["id"] for a in APPS}
    if name in allowed and action in ("start", "stop"):
        if name == "vuln-mutillidae-www" and action == "start":
            run_docker(["start", "vuln-mutillidae-db"])
        run_docker([action, name])
    return redirect(url_for("index"))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80)
