# Base digest witnessed by hosted inventory run 48753149221.
FROM python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN apt-get update && apt-get install -y --no-install-recommends openssl=3.5.10-1~deb13u1 libssl3t64=3.5.10-1~deb13u1 openssl-provider-legacy=3.5.10-1~deb13u1 libc-bin=2.41-12+deb13u6 libc6=2.41-12+deb13u6 libzstd1=1.5.7+dfsg-1+deb13u1 passwd=1:4.17.5-0+deb13u1 login.defs=1:4.17.5-0+deb13u1 && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 quantedge && useradd -u 10001 -g 10001 -M quantedge
# The synthetic service uses the standard library; retain no pip installer.
RUN python -m pip uninstall -y setuptools wheel pip \
    && python -c 'import importlib.util as u; assert all(u.find_spec(n) is None for n in ("pip","setuptools","wheel"))'
WORKDIR /app
COPY quantedge /app/quantedge
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
ENTRYPOINT ["python","-m","quantedge.research_service"]
CMD ["--root","/state","--policy","/policy.json"]
