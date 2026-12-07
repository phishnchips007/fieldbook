.PHONY: pki pki-clean web up down scan eval eval-recommendation eval-architecture knowledge replay-data
DC = docker compose

pki:        ## generate test-only lab certificates (git-ignored)
	docker run --rm -v "$(CURDIR)/lab/pki:/pki" alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f sh -c 'apk add -q openssl && sh /pki/make-pki.sh'
pki-clean:
	rm -rf lab/pki/out
web:       ## build the UI that the API serves at http://localhost:8000
	npm --prefix web ci --silent && npm --prefix web run -s build
up: pki web    ## lab + api + db + UI
	$(DC) up -d --build
down:
	$(DC) down
scan:       ## scan every allowlisted target; writes scans/<id>.json and scans/latest.json
	mkdir -p scans
	$(DC) run --rm --build scanner scan
eval:       ## compare the latest scan with the lab's ground truth
	uv run python -m evals.discovery scans/latest.json
# Baseline vs AI analyst (evals/recommendation.py), in the API container so it uses the app's own
# database search. ARGS="--analyst --runs 3" replays saved answers; adding --live makes paid calls.
eval-recommendation:
	$(DC) run --rm -v "$(CURDIR)/evals:/app/evals" api python -m evals.recommendation $(ARGS)

eval-architecture:
	$(DC) run --rm -v "$(CURDIR)/evals:/app/evals" api python -m evals.architecture $(ARGS)

# Snapshot one recorded survey for the replay build (web/public/replay/), then `npm --prefix web run build:replay`.
replay-data:
	$(DC) run --rm -v "$(CURDIR)/web/public:/app/web/public" -v "$(CURDIR)/fieldbook:/app/fieldbook:ro" api python -m fieldbook.replay --scan $(SCAN)

# Download the standards corpus (fieldbook/knowledge/sources.yaml) into knowledge/cache/ and split it
# into passages. Reuses files already downloaded; add ARGS=--refresh to fetch them again.
knowledge:
	uv run python -m fieldbook.knowledge.fetch $(ARGS)
	$(DC) restart api
