.PHONY: config up down logs test

config:
	python3 scripts/gen-nginx-conf.py

up: config
	docker compose up -d --build

down:
	docker compose down -v

logs:
	docker compose logs -f

test: up
	./scripts/test-flow.sh
