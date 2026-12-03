
import json, struct, base64, urllib.request, urllib.error, uuid, os, time, urllib.parse
API="https://api.e2b.dev"
def _key(): return os.environ["E2B_API_KEY"]
def api(path, body=None, method=None, timeout=20):
    data=json.dumps(body).encode() if body is not None else None
    req=urllib.request.Request(API+path, data=data, headers={"X-API-Key":_key(),"Content-Type":"application/json"}, method=method or ("POST" if data else "GET"))
    try:
        r=urllib.request.urlopen(req, timeout=timeout); return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read())
        except Exception: return e.code, {}
def create(template="base", timeout=900, metadata=None):
    st,j=api("/sandboxes", {"templateID":template,"timeout":timeout,"metadata":metadata or {}})
    if st!=201: raise RuntimeError(f"create failed {st}: {j}")
    return j
def get(sid):
    st,j=api(f"/sandboxes/{sid}"); return j if st==200 else {}
def sandbox(purpose):
    s=find(purpose)
    if not s: return None,None
    d=get(s["sandboxID"]); return s["sandboxID"], d.get("envdAccessToken")
def list_running():
    st,j=api("/sandboxes?state=running"); return j if st==200 else []
def set_timeout(sid, seconds): return api(f"/sandboxes/{sid}/timeout", {"timeoutS":seconds})
def kill(sid): return api(f"/sandboxes/{sid}", method="DELETE")
def _envd(sid, tok, method, body, timeout=60, port=49983):
    payload=json.dumps(body).encode(); data=b"\x00"+struct.pack(">I",len(payload))+payload
    req=urllib.request.Request(f"https://{port}-{sid}.e2b.app/"+method, data=data, headers={"Content-Type":"application/connect+json","Connect-Protocol-Version":"1","X-Access-Token":tok}, method="POST")
    return urllib.request.urlopen(req, timeout=timeout).read()
def _events(raw):
    i=0
    while i+5<=len(raw):
        flags=raw[i]; ln=struct.unpack(">I",raw[i+1:i+5])[0]; yield flags, raw[i+5:i+5+ln]; i+=5+ln
def run(sid, tok, cmd, timeout=60, envs=None, cwd=None):
    proc={"cmd":"/bin/bash","args":["-lc",cmd],"envs":envs or {}}
    if cwd: proc["cwd"]=cwd
    raw=_envd(sid,tok,"process.Process/Start",{"process":proc},timeout=timeout+15)
    out=[]; err=[]; code=None
    for flags,p in _events(raw):
        try: j=json.loads(p)
        except Exception: continue
        ev=j.get("event",{})
        if "data" in ev:
            d=ev["data"]
            if "stdout" in d: out.append(base64.b64decode(d["stdout"]))
            if "stderr" in d: err.append(base64.b64decode(d["stderr"]))
        if "end" in ev:
            s=ev["end"].get("status",""); code=0 if "exit status 0" in s else (int(s.split()[-1]) if s.split()[-1].isdigit() else 1)
    return code, b"".join(out).decode(errors="replace"), b"".join(err).decode(errors="replace")
def upload(sid, tok, path, data, timeout=180):
    boundary=uuid.uuid4().hex
    body=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"f\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode()+data+f"\r\n--{boundary}--\r\n".encode()
    url=f"https://49983-{sid}.e2b.app/files?path={urllib.parse.quote(path)}&username=user"
    req=urllib.request.Request(url, data=body, headers={"Content-Type":f"multipart/form-data; boundary={boundary}","X-Access-Token":tok}, method="POST")
    r=urllib.request.urlopen(req, timeout=timeout); return r.status, r.read()[:300]
def download(sid, tok, path, timeout=180):
    url=f"https://49983-{sid}.e2b.app/files?path={urllib.parse.quote(path)}&username=user"
    req=urllib.request.Request(url, headers={"X-Access-Token":tok}); return urllib.request.urlopen(req, timeout=timeout).read()
def find(purpose):
    for s in list_running():
        if (s.get("metadata") or {}).get("purpose")==purpose:
            return s
    return None
