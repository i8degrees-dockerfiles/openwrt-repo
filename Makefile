
all: recreate

help:
	@echo -e "$(shell basename "$0") usage"
	@echo
	@echo -e "Docker container build targets:"
	@echo -e "  recreate (default), build, up, down, logs"
	@echo
recreate:
	make down build up logs
build:
	docker compose build
up:
	docker compose up -d
down:
	docker compose down
logs:
	docker compose logs

