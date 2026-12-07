LAB = docker compose -f lab/compose.yaml

pki:        ## generate test-only lab certificates (git-ignored)
	docker run --rm -v "$(CURDIR)/lab/pki:/pki" alpine:3.22 sh -c 'apk add -q openssl && sh /pki/make-pki.sh'
pki-clean:
	rm -rf lab/pki/out
lab-up: pki
	$(LAB) up -d --build
lab-down:
	$(LAB) down
scan:       ## scan every allowlisted target; writes scans/<id>.json and scans/latest.json
	mkdir -p scans
	$(LAB) run --rm --build scanner scan
eval:       ## compare the latest scan with the lab's ground truth
	uv run python -m evals.discovery scans/latest.json
