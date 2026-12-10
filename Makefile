.PHONY: build tidy run test-upstream clean release

VERSION ?= 0.0.2-beta
RELEASE_TARGETS := darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64

build:
	go build -o bin/ipproxy ./cmd/ipproxy
	go build -o bin/testupstream ./cmd/testupstream

# 跨平台发布：制品文件名带版本号，每平台附打包（win=zip 其余=tar.gz，含README）+ SHA256 校验和
release:
	@mkdir -p dist
	@rm -f dist/ipproxy-darwin-amd64 dist/ipproxy-darwin-arm64 dist/ipproxy-linux-amd64 dist/ipproxy-linux-arm64 dist/ipproxy-windows-amd64.exe dist/ipproxy-windows-arm64.exe
	@for t in $(RELEASE_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; \
		if [ $$os = windows ]; then ext=".exe"; fi; \
		name=ipproxy-$(VERSION)-$$os-$$arch; \
		echo "building $$name"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/$$name$$ext ./cmd/ipproxy || exit 1; \
		if [ $$os = windows ]; then \
			(cd dist && zip -q -j $$name.zip $$name$$ext README.md) || exit 1; \
		else \
			tar -czf dist/$$name.tar.gz -C dist $$name$$ext README.md || exit 1; \
		fi; \
	done
	@cd dist && (shasum -a 256 ipproxy-$(VERSION)-* || sha256sum ipproxy-$(VERSION)-*) > SHA256SUMS-$(VERSION).txt
	@ls -lh dist/

tidy:
	go mod tidy

run: build
	./bin/ipproxy

# 本机端到端验证用的直连上游代理（模拟池内节点）
test-upstream: build
	./bin/testupstream

clean:
	rm -rf bin
