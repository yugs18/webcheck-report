# Isolated staging first

No live release approved. Use [local startup](LOCAL_DEVELOPMENT.md) during development. For a Linux staging host install Docker Engine and recent Compose supporting `!override`. Restrict the host firewall to operator access while testing. Only publish 80/443 to the trusted edge. Point your domain at the host and ensure Caddy can issue a certificate. Review [worker isolation](WORKER_ISOLATION.md) and [security](SECURITY.md).

```bash
umask 077
cp -n .env.example .env
# Fill distinct random credentials and hostname privately, see CONFIGURATION.md.
docker compose config --quiet
docker compose build
docker compose up -d
docker compose ps
docker compose exec web python -VV
docker compose exec web python manage.py check --deploy
docker compose exec web python manage.py createagency studio
docker compose logs --tail=50 worker
```

This base configuration intentionally denies normal external scan connectivity. Verify migrations, login, cookies, CSRF and worker heartbeat. The default Postgres init script applies only on a fresh volume. Never supply an existing live volume as a test. Use a separate staging domain, database and credentials. Before enabling actual outbound reviews, provision and verify external egress and network separation independently. Set WEBCHECK_FILTERED_NETWORK to the tested network in the secure deployment environment. Only in that environment:

```bash
docker compose -f compose.yaml -f compose.production.yaml config --quiet
docker compose -f compose.yaml -f compose.production.yaml up -d --build
```

Run operator-authorized staging checks and [release gates](RELEASE_CHECKLIST.md) before pilot. No runtime Docker evidence yet. Never enable unrestricted outbound traffic as a workaround. For upgrades: back up, drain jobs, stop writers, build and verify pinned revision, run migrations once, smoke-test. For rollback stop services, restore to a new DB, check with matching old revision before redirecting traffic. Preserve original volumes and archives. Never `down -v` on customer data.
