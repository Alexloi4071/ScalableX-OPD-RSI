"""Optional scorecard on reef (https://github.com/Human-Agent-Society/reef): each change is a record holding its
prediction; once live results come in, a report scores it (live / predicted). Without REEF_URL this is a no-op."""
import json, os, urllib.parse, urllib.request

def validate_reef_url(raw_url: str) -> str:
    u = urllib.parse.urlparse(str(raw_url or "").strip())
    host = (u.hostname or "").lower().strip()
    if u.username or u.password or not host or not (u.scheme == "https" or (u.scheme == "http" and host in {"localhost", "127.0.0.1", "::1"})):
        raise ValueError(f"Invalid REEF_URL (requires https:// or http://localhost without credentials): {raw_url!r}")
    return str(raw_url).strip().rstrip("/")

def _post(path, body):
    url = os.environ.get("REEF_URL", "").strip()
    if not url: return None
    base, token = validate_reef_url(url), os.environ.get("REEF_TOKEN", "").strip()
    if not token: raise ValueError("REEF_TOKEN must be set when REEF_URL is configured (default fallback removed)")
    req = urllib.request.Request(base + path, json.dumps(body).encode(), {"Content-Type": "application/json",
                                 "Authorization": f"Bearer {token}", "x-reef-scenario": os.environ.get("REEF_SCENARIO", "agent-rsi")})
    with urllib.request.urlopen(req, timeout=30) as r: return json.loads(r.read())

def record(rid, prompt, prediction): return _post("/reef/records", {"agent_record_id": rid, "request_type": "inference", "payload": {"model": "research",
             "messages": [{"role": "user", "content": prompt}], "response": {"choices": [{"message": {"role": "assistant", "content": prediction}}]}}})
def report(rid, score, feedback): return _post("/reef/report", {"score": score, "feedback": feedback, "references": [rid]})
