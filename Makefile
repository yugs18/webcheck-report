export WEBCHECK_LOCAL=1
export PYTHONUNBUFFERED=1
RUN=uv run --frozen
.PHONY: setup dev worker migrate test check security lint stop logs backup restore
setup:
	uv python install 3.14
	uv sync --frozen
	$(RUN) python scripts/setup.py
dev:
	$(RUN) python manage.py runserver 127.0.0.1:8000
worker:
	$(RUN) python manage.py scanworker
migrate:
	$(RUN) python manage.py migrate
check:
	$(RUN) python manage.py check
test:
	$(RUN) python -m unittest discover -s tests
	$(RUN) python manage.py test agency
security:
	$(RUN) bash scripts/verify.sh
lint:
	$(RUN) ruff check webcheck agency tests scripts manage.py
	$(RUN) mypy webcheck agency scripts manage.py
stop:
	docker compose stop
logs:
	docker compose logs --tail=80
backup:
	bash scripts/db.sh backup
restore:
	bash scripts/db.sh restore
