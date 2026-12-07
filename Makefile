.PHONY: pki pki-clean web up down scan eval
DC = docker compose

pki:        ## generate test-only lab certificates (git-ignored)
	docker run --rm -v "$(CURDIR)/lab/pki:/pki" alpine:3.22 sh -c 'apk add -q openssl && sh /pki/make-pki.sh'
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
