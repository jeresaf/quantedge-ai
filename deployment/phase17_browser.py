"""Actual Chrome WebDriver qualification; hosted CI only, stdlib client.

No third-party Python runtime packages. Requires runner's Chrome/ChromeDriver.
Screenshots contain fabricated evidence only, not credential material.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from urllib.request import Request,urlopen
from urllib.error import HTTPError
import socket

from quantedge import control_centre as d,control_read_models as m
from quantedge import phase15_report as research,phase16_report as paper
from quantedge.experiment_registry import canonical

def require(ok,message):
    if not ok:raise AssertionError(message)

def command(base,path,body=None,method=None):
    data=None if body is None else json.dumps(body).encode()
    request=Request(base+path,data=data,headers={"Content-Type":"application/json"},method=method)
    with urlopen(request,timeout=30) as res:return json.load(res)["value"]

def run(out):
    driver=shutil.which("chromedriver")
    if not driver and os.environ.get("CHROMEWEBDRIVER"):
        driver=str(Path(os.environ["CHROMEWEBDRIVER"])/"chromedriver")
    require(driver and Path(driver).is_file(),"ChromeDriver required")
    with TemporaryDirectory() as directory:
        root=Path(directory);bundle=root/"bundle";paper.create(bundle)
        pin=hashlib.sha256((bundle/"packet.json").read_bytes()).hexdigest()
        rp=root/"research.json";rp.write_text(canonical(research.qualification())+"\n")
        snapshot=m.load(bundle,pin,rp,hashlib.sha256(rp.read_bytes()).hexdigest())
        passwords={role:"browser-fixture-"+role+"-only" for role in d.ROLES}
        with d.LocalServer(0,d.credential_record(passwords),snapshot) as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
                base="http://127.0.0.1:"+str(port);site="http://127.0.0.1:"+str(server.server_port)
                proc=subprocess.Popen([driver,"--port="+str(port),"--allowed-ips=127.0.0.1"],
                                      stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:
                    for _ in range(50):
                        try:
                            if command(base,"/status")["ready"]:break
                        except OSError:pass
                        time.sleep(.2)
                    else:raise RuntimeError("ChromeDriver not ready")
                    checks=[]
                    for role in ("administrator","viewer"):
                        session=command(base,"/session",{"capabilities":{"alwaysMatch":{"browserName":"chrome",
                            "goog:chromeOptions":{"args":["--headless=new","--disable-dev-shm-usage","--no-first-run",
                                                           "--disable-background-networking","--no-default-browser-check"]}}}})
                        sid=session["sessionId"];prefix="/session/"+sid
                        def call(path,body=None,method=None):return command(base,prefix+path,body,method)
                        def js(script):return call("/execute/sync",{"script":script,"args":[]})
                        try:
                            token=base64.b64encode((role+":"+passwords[role]).encode()).decode()
                            call("/goog/cdp/execute",{"cmd":"Network.enable","params":{}})
                            call("/goog/cdp/execute",{"cmd":"Network.setExtraHTTPHeaders","params":{"headers":{"Authorization":"Basic "+token}}})
                            for width in ((1280,390) if role=="administrator" else (390,)):
                                call("/goog/cdp/execute",{"cmd":"Emulation.setDeviceMetricsOverride",
                                      "params":{"width":width,"height":900,"deviceScaleFactor":1,"mobile":False}})
                                for route,(title,roles) in d.ROUTES.items():
                                    call("/url",{"url":site+route})
                                    if role not in roles:
                                        require(js("return document.body.innerText.includes('Role denied')"),"forbidden browser route accessible")
                                        checks.append({"role":role,"width":width,"route":route,"status":"DENIED"})
                                        continue
                                    result=js("""return {heading:document.querySelector('h1')?.textContent,
                                        language:document.documentElement.lang,
                                        nav:document.querySelectorAll('nav [aria-current=page]').length,
                                        main:document.querySelectorAll('main').length,
                                        bodyWidth:document.documentElement.scrollWidth,
                                        viewport:innerWidth,
                                        css:getComputedStyle(document.querySelector('header')).backgroundColor,
                                        tables:[...document.querySelectorAll('table')].every(t=>t.caption&&t.querySelector('th[scope=col]')),
                                        notice:document.body.innerText.includes('admissions blocked')};""")
                                    require(result["heading"]==title and result["language"]=="en"
                                            and result["nav"]==result["main"]==1 and result["notice"]
                                            and result["tables"] and result["bodyWidth"]<=result["viewport"]
                                            and result["css"]=="rgb(16, 34, 56)","browser layout or semantic check failed: "+route+" "+str(result))
                                    # Keyboard Tab must reach skip link; Enter navigates to focusable main.
                                    call("/actions",{"actions":[{"type":"key","id":"keyboard","actions":[
                                         {"type":"keyDown","value":"\ue004"},{"type":"keyUp","value":"\ue004"}]}]})
                                    require(js("return document.activeElement.classList.contains('skip')"),"skip link keyboard focus failed")
                                    call("/actions",{"actions":[{"type":"key","id":"keyboard","actions":[
                                         {"type":"keyDown","value":"\ue007"},{"type":"keyUp","value":"\ue007"}]}]})
                                    require(js("return document.activeElement.id==='main'"),"skip link destination focus failed")
                                    checks.append({"role":role,"width":width,"route":route,"status":"PASS"})
                                    if role=="administrator" and route in ("/","/operations","/portfolio"):
                                        name="overview" if route=="/" else route[1:]
                                        (out/(name+"-"+str(width)+".png")).write_bytes(base64.b64decode(call("/screenshot")))
                        finally:call("",method="DELETE")
                    require(len(checks)==18,"browser route inventory mismatch")
                    report={"classification":"LOCAL_FIXTURE_BROWSER_QUALIFICATION_ONLY","checks":checks,
                            "browser_routes":len(checks),"passed":sum(x["status"]=="PASS" for x in checks),
                            "denied":sum(x["status"]=="DENIED" for x in checks),
                            "production_admission":False,"full_wcag_conformance_established":False}
                    (out/"browser.json").write_text(canonical(report)+"\n")
                    print(canonical(report))
                finally:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
            finally:server.shutdown();thread.join(5)

if __name__=="__main__":run(Path(sys.argv[1]))
