.PHONY: test prioritize trivy-example

test:
	python -m unittest discover -s tests

prioritize:
	python scripts/vuln_prioritizer.py --trivy data/trivy-sample.json --openvas data/openvas-sample.csv --format md

trivy-example:
	trivy image --format json --output reports/trivy-nginx-1.21.6.json nginx:1.21.6-alpine
