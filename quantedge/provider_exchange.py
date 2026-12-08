"""Offline operator-supplied model response, bound to the exact request.
No model network calls, credentials, shell execution or model authentication.
"""
from pathlib import Path
from hashlib import sha256
import re
from .agent_contracts import parse,strict,MAX_OUTPUT,MAX_REQUEST
from .experiment_registry import canonical,digest

MAX_ENVELOPE=65536

class RecordedProvider:
    def __init__(self,path):
        path=Path(path)
        if path.is_symlink() or not path.is_file():
            raise ValueError("unsafe response file")
        with path.open("rb") as f:
            raw=f.read(MAX_ENVELOPE+1)
        if len(raw)>MAX_ENVELOPE: raise ValueError("response envelope too large")
        value=parse(raw.decode("utf-8"),MAX_ENVELOPE)
        strict(value,("schema","request_sha256","model_label","response"))
        if type(value["schema"]) is not int or value["schema"]!=1:
            raise ValueError("unsupported response schema")
        if not isinstance(value["request_sha256"],str) or not re.fullmatch("[0-9a-f]{64}",value["request_sha256"]):
            raise ValueError("invalid request fingerprint")
        if not isinstance(value["model_label"],str) or not re.fullmatch("[A-Za-z0-9._:/-]{1,80}",value["model_label"]):
            raise ValueError("invalid model label")
        if not isinstance(value["response"],str) or len(value["response"].encode("utf-8"))>MAX_OUTPUT:
            raise ValueError("invalid recorded response")
        self._request_hash=value["request_sha256"]
        self._response=value["response"]
        self.identity="recorded:"+sha256(raw).hexdigest()
        self.model_label=value["model_label"]
    def propose(self,request):
        obj=parse(request,MAX_REQUEST)
        if digest(obj)!=self._request_hash:
            raise PermissionError("response belongs to another request")
        return self._response
