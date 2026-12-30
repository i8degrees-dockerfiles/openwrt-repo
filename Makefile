
PROJECT_NAME				:= openwrt-repo-1
# Docker container names
NGINX_REPOSITORY		:= openwrt-repo-nginx-1
GUNICORN_REPOSITORY	:= openwrt-repo-gunicorn-app-socket-1

GLOBAL_DOCKER_OPTS	:= --progress=plain

all: recreate

help:
	@echo "$(PROJECT_NAME) usage"
	@echo
	@echo "Targets:"
	@echo "  help, recreate (*), build, up, down, restart, logs"
	@echo "  shell_nginx, shell_gunicorn"
	@echo
	@echo "* signifies the default build target"
	@echo
	@echo "  recreate         Run the full development workflow of taking the"
	@echo "                   containers down, bring them back up and then"
	@echo "                   printing the logs of the two services"
	@echo
	@echo "  build            Build the docker containers from the Dockerfile"
	@echo "  up               Bring the containers online (and remove orphans)"
	@echo "  down             Shut the containers down (offline)."
	@echo "  restart          Restart the docker containers."
	@echo "  logs             Print the current logs from both containers"
	@echo "  shell_nginx      Enter the console of the nginx service container."
	@echo "  shell_gunicorn   Enter the console of the gunicorn service container."
	@echo
recreate:
	make down build up; sleep 2s && make logs
build:
	docker compose $(GLOBAL_DOCKER_OPTS) build
up:
	docker compose up -d --remove-orphans
down:
	docker compose down
restart:
	docker compose restart
logs:
	docker compose logs
shell_nginx:
	docker exec -it $(NGINX_REPOSITORY) /bin/bash
shell_gunicorn:
	docker exec -it $(GUNICORN_REPOSITORY) /bin/bash

