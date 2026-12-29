COMPOSE = docker compose
DEBUG_COMPOSE = docker compose -f docker-compose.yml -f docker-compose.debug.yml
SSH = ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null

.PHONY: build up down logs debug shell rebuild

build:
	$(COMPOSE) build

up:
	$(COMPOSE) up -d

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f

debug:
	$(DEBUG_COMPOSE) up -d

shell:
	$(SSH) -p 2222 root@127.0.0.1

rebuild:
	$(COMPOSE) build --no-cache
