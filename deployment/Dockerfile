# Candidate runtime: base digest and package versions require release qualification.
FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 quantedge && useradd -u 10001 -g 10001 -M quantedge
WORKDIR /app
COPY quantedge /app/quantedge
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
ENTRYPOINT ["python","-m","quantedge.research_service"]
CMD ["--root","/state","--policy","/policy.json"]
