"""Two fixed offline adapter implementations sharing one reviewed wire contract.
No network endpoints, dynamic models, provider credentials or automatic fallback.
"""
from .experiment_registry import digest
from .intelligence_architecture import BY_NAME,rehearse
from .intelligence_checkpoint import view,validate
from .intelligence_providers import decode,encode,validate_request,PROVIDER,select_provider
from .intelligence_specialists import run

MOCK="fixture-mock-adapter-v1"
SPECIALIST="fixture-specialist-adapter-v1"
PROFILES=(MOCK,SPECIALIST)
POLICIES=("baseline-v1","split-v1")
SPLIT_ROLES=("RESEARCH","VALIDATION","RISK")

def routing(name):
    if type(name) is not str or name not in POLICIES:
        raise PermissionError("unknown offline routing policy")
    body={"schema":1,"name":name,"classification":"OFFLINE_ADAPTER_ROUTING_ONLY",
          "role_profiles":{role:SPECIALIST if name=="split-v1" and role in SPLIT_ROLES else MOCK
                           for role in BY_NAME},
          "external_model_calls":0,"automatic_fallback":False,"automatic_retry":False}
    return dict(body,sha256=digest(body))

def selected(name,role):
    if type(role) is not str or role not in BY_NAME:raise PermissionError("unknown role")
    return routing(name)["role_profiles"][role]

class SpecialistAdapter:
    """Compute the response using the existing specialist functions, not FixtureMock.complete."""
    def complete(self,raw):
        req=validate_request(decode(raw))
        plan=rehearse(req["scenario"])
        for cursor in range(1,len(plan["events"])+1):
            prefix=plan["events"][:cursor]
            state=view(plan,prefix,validate(plan,prefix))
            if state["sha256"]!=req["checkpoint_sha256"]:continue
            report=run(state)
            row=next((r for r in report["outputs"] if r["role"]==req["role"]),None)
            if row is None or row["status"]=="NOT_ROUTED":break
            result={"schema":1,"provider":PROVIDER,"request_sha256":req["sha256"],
                    "product":row["output"],"external_model_calls":0,"usage_measured":False}
            return encode(dict(result,sha256=digest(result)))
        raise PermissionError("specialist profile requires a recorded noncancelled fixture prefix")

def adapter(profile):
    if profile==MOCK:return select_provider(PROVIDER)
    if profile==SPECIALIST:return SpecialistAdapter()
    raise PermissionError("unknown or external adapter")
