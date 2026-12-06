VERSION := $(or $(shell git tag --points-at HEAD),dev)

all: run

clean:
	rm -rf dist
	rm -rf *.coverage
	rm -rf *.save

dist: clean
	mkdir dist
	CGO_ENABLED=0 go build -o dist/gerberos -ldflags "-X main.version=$(VERSION)" ./cmd/gerberos

release: dist
	cp -r licenses-third-party gerberos.toml gerberos.service LICENSE dist
	cd dist && tar czvf gerberos-$(VERSION).tar.gz *
	cd dist && sha256sum gerberos-$(VERSION).tar.gz > gerberos-$(VERSION).tar.gz.sha256

run: dist
	dist/gerberos

test: clean
	go test -v -coverprofile=gerberos.coverage ./...
	go tool cover -html=gerberos.coverage

test_system: clean
	go test -v -tags=system -coverprofile=gerberos.coverage ./...
	go tool cover -html=gerberos.coverage
