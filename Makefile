.DEFAULT_GOAL := help

IMAGE ?= ghcr.io/daelmaselli/imageria
FILES ?=
MSG ?=
ARGS ?=

.PHONY: help build up commit push git-push dev-publish

help:
	@printf '%s\n' \
	  'make build                 Build the local image with development metadata' \
	  'make up                    Build and recreate the local Compose service' \
	  'make commit FILES="..." MSG="fix: ..."' \
	  'make push                  Build and publish multi-platform :devel to GHCR' \
	  'make git-push              Push the current Git branch to its upstream' \
	  'make dev-publish FILES="..." MSG="fix: ..."  Commit, build, push source and publish :devel'

build:
	./devel/build.sh $(ARGS)

up: build
	./devel/up.sh $(ARGS)

commit:
	@test -n "$(strip $(FILES))" || { echo 'Set FILES to the paths to commit.' >&2; exit 2; }
	@test -n "$(strip $(MSG))" || { echo 'Set MSG to a Conventional Commit message.' >&2; exit 2; }
	git add -- $(FILES)
	git commit -m "$(MSG)"

git-push:
	git push

push:
	./devel/publish-dev.sh "$(IMAGE)"

dev-publish: commit build
	@test -z "$$(git status --porcelain)" || { echo 'Commit or discard all other working-tree changes before publishing.' >&2; exit 2; }
	$(MAKE) git-push
	$(MAKE) push IMAGE="$(IMAGE)"
