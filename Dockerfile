# Pinned to the multi-arch index digest, not just the tag: the tag moves to a
# new build every few days, and CI and the VM build at different times.
# Dependabot (.github/dependabot.yml) proposes digest updates as pull requests,
# so Debian security fixes still arrive, through CI.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

# Don't run the app as root. If something in the app or a dependency were
# exploited, the attacker gets an unprivileged user inside the container
# rather than root. The UID is fixed so the host's ./data directory can be
# chown'ed to match it (see README, "Deployment").
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin app

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

# SQLite file lives here, volume-mounted in docker-compose so data survives container restarts
RUN mkdir -p /app/data && chown app:app /app/data

USER app

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
