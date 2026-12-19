# Contributing to rcap-go

## Issues

Choose the issue template for a bug or feature request.
For bugs, include steps to reproduce the problem and the output of `rcap -v`.
Remove sensitive data from logs and configuration snippets. Avoid uploading
packet captures containing private traffic.

## Pull requests

1. Start from `develop` and target `develop` in your pull request.
   The `main` branch tracks releases.
2. Follow the [development guide](README-dev.md) to set up your environment.
   Add tests for behavior changes and update the relevant documentation.
3. Run `make format`, `make lint`, `make vet`, `make show-usage` and `make test`.
   CI also runs the tests with the race detector on Go 1.26 and 1.27.
4. Write commit messages in English using [Conventional Commits](https://www.conventionalcommits.org/).
   Explain the change in your pull request, link any related issue and describe
   how you tested it.
