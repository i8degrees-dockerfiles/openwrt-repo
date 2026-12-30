
# Docker repository name
NGINX_REPOSITORY	:= openwrt-repo-nginx-1
GUNICORN_REPOSITORY	:= openwrt-repo-gunicorn-app-socket-1

GLOBAL_DOCKER_OPTS	:= --progress=plain

all: recreate

help:
	@echo "$(shell basename "$0") usage"
	@echo
	@echo "Docker container build targets:"
	@echo "  recreate (*), build, up, down, logs, restart"
	@echo "  shell"
	@echo
	@echo "* signifies the default build target"
	@echo
recreate:
	make down build up logs
build:
	docker compose $(GLOBAL_DOCKER_OPTS) build
up:
	docker compose up -d
down:
	docker compose down
restart:
	docker compose restart
logs:
	docker compose logs
shell:
	docker exec -it $(NGINX_REPOSITORY) /bin/bash
shell_gunicorn:
	docker exec -it $(GUNICORN_REPOSITORY) /bin/bash

