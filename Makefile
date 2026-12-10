.DEFAULT_GOAL := help

IMAGE ?= ghcr.io/daelmaselli/imageria
FILES ?=
MSG ?=
ARGS ?=

.PHONY: help build up commit push dev-image-push dev-publish

help:
	@printf '%s\n' \
	  'make build                 Build the local image with development metadata' \
	  'make up                    Build and recreate the local Compose service' \
	  'make commit FILES="..." MSG="fix: ..."' \
	  'make push                  Push the current branch to its upstream' \
	  'make dev-image-push        Build and push :dev-<commit> and the moving :devel tag' \
	  'make dev-publish FILES="..." MSG="fix: ..."  Commit, push source and publish dev image'

build:
	./devel/build.sh $(ARGS)

up:
	./devel/up.sh $(ARGS)

commit:
	@test -n "$(strip $(FILES))" || { echo 'Set FILES to the paths to commit.' >&2; exit 2; }
	@test -n "$(strip $(MSG))" || { echo 'Set MSG to a Conventional Commit message.' >&2; exit 2; }
	git add -- $(FILES)
	git commit -m "$(MSG)"

push:
	git push

dev-image-push:
	./devel/publish-dev.sh "$(IMAGE)"

dev-publish: commit
	@test -z "$$(git status --porcelain)" || { echo 'Commit or discard all other working-tree changes before publishing.' >&2; exit 2; }
	$(MAKE) push
	$(MAKE) dev-image-push IMAGE="$(IMAGE)"
