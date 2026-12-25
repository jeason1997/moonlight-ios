#!/bin/sh
set -eu
cd "$(dirname "$0")/natpierce-ios"
go test ./...
version=$(go list -m -f '{{.Version}}' golang.org/x/mobile)
export GOBIN="$(go env GOPATH)/bin"
export PATH="$GOBIN:$PATH"
go install "golang.org/x/mobile/cmd/gomobile@$version"
gomobile init
gomobile bind -trimpath -target=ios -o ../App.xcframework ./app
