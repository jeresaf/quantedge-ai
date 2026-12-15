"""Loopback-only mutual TLS reservation boundary; no inference or provider network."""
import hashlib
import hmac
from pathlib import Path
import re
import socket
import ssl
import sqlite3
import time
from .d13_local_broker import dispatch,check_storage,DENIED,DEADLINE
from quantedge.experiment_registry import canonical

def server_context(cert,key,ca):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_cert_chain(cert,key)
    ctx.load_verify_locations(cafile=ca)
    ctx.num_tickets=0
    return ctx

def client_context(ca,cert=None,key=None):
    ctx=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile=ca)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.check_hostname=True
    if (cert is None)!=(key is None): raise ValueError("client key and certificate required together")
    if cert is not None: ctx.load_cert_chain(cert,key)
    return ctx

def fingerprint(cert):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(cert).read_text())).hexdigest()

def authorized(conn,expected):
    if type(expected) is not str or not re.fullmatch("[0-9a-f]{64}",expected):
        raise ValueError("pinned certificate required")
    cert=conn.getpeercert(binary_form=True)
    return bool(cert and hmac.compare_digest(hashlib.sha256(cert).hexdigest(),expected))

def receive(conn):
    end=time.monotonic()+DEADLINE
    data=bytearray()
    while True:
        remain=end-time.monotonic()
        if remain<=0: raise TimeoutError("frame deadline")
        conn.settimeout(remain)
        b=conn.recv(1)
        if b==b"\n": return bytes(data)
        if not b: raise ValueError("incomplete frame")
        data.extend(b)
        if len(data)>512: raise ValueError("frame too large")

def validate_listener(listener,ctx,client_pin,connections):
    if (listener.family!=socket.AF_INET or listener.getsockname()[0]!="127.0.0.1"
            or type(connections) is not int or not 1<=connections<=32
            or type(client_pin) is not str or not re.fullmatch("[0-9a-f]{64}",client_pin)
            or ctx.verify_mode!=ssl.CERT_REQUIRED
            or ctx.minimum_version!=ssl.TLSVersion.TLSv1_3
            or ctx.maximum_version!=ssl.TLSVersion.TLSv1_3):
        raise PermissionError("restricted transport required")

def serve(listener,ctx,ledger,client_pin,connections):
    """Reject transport misconfiguration before any storage access."""
    validate_listener(listener,ctx,client_pin,connections)
    check_storage(ledger)
    return serve_requests(listener,ctx,client_pin,connections,lambda raw:dispatch(raw,ledger))

def serve_requests(listener,ctx,client_pin,connections,dispatch_request):
    """Internal transport primitive; dispatcher selected by trusted fixture supervisor."""
    validate_listener(listener,ctx,client_pin,connections)
    listener.settimeout(10)
    stats={"connections":0,"tls_denied":0,"pin_denied":0,"request_denied":0,"reserved":0}
    for _ in range(connections):
        raw,_=listener.accept()
        stats["connections"]+=1
        with raw:
            raw.settimeout(DEADLINE)
            try:
                conn=ctx.wrap_socket(raw,server_side=True)
            except (ssl.SSLError,OSError):
                stats["tls_denied"]+=1
                continue
            with conn:
                result=DENIED.copy()
                try:
                    # TLS is authenticated before any ledger lookup or mutation.
                    if not authorized(conn,client_pin):
                        stats["pin_denied"]+=1
                        try: receive(conn)
                        except (ValueError,OSError): pass
                    else:
                        try:
                            result=dispatch_request(receive(conn))
                        except (ValueError,KeyError,TypeError,PermissionError,OSError,RecursionError,sqlite3.Error):
                            stats["request_denied"]+=1
                        else:
                            if result["status"]=="RESERVED_FIXTURE_ONLY":
                                stats["reserved"]+=1
                            else:
                                stats["request_denied"]+=1
                    conn.settimeout(DEADLINE)
                    conn.sendall(canonical(result).encode())
                except (ssl.SSLError,OSError):
                    # A completed reservation remains encumbered if delivery fails.
                    pass
    return stats

def exchange(port,ctx,raw,hostname="localhost"):
    if type(port) is not int or not 1<=port<=65535 or hostname not in ("localhost","wrong.invalid"):
        raise ValueError("restricted loopback fixture")
    if type(raw) is not bytes or len(raw)>1024:
        raise ValueError("bounded fixture bytes required")
    with socket.create_connection(("127.0.0.1",port),timeout=5) as sock:
        with ctx.wrap_socket(sock,server_hostname=hostname) as conn:
            # Explicit application frame: server reads until timeout/EOF.
            # TLS cannot half-close without ending the TLS stream; use a single
            # newline-terminated canonical JSON request instead.
            conn.sendall(raw+b"\n")
            data=bytearray()
            while True:
                b=conn.recv(4096)
                if not b:break
                data.extend(b)
                if len(data)>4096:raise ValueError("response limit")
            return bytes(data)
