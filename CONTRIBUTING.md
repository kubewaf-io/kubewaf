# Contributing

**Canonical contributing guide:**  
[https://kubewaf.io/docs/contribute/contributing/](https://kubewaf.io/docs/contribute/contributing/)

Source for that site: [kubewaf-io/website](https://github.com/kubewaf-io/website)  
(optional local checkout path often named `website2/` — **not** tracked in this monorepo).

## This repository

Wasm engine submodules are not in this tree. The operator is `cmd/operator`. Tests are `make test`. The Kind smoke script is `bash test/e2e/v1alpha1/run.sh` and needs Docker, kind, kubectl, and Helm. `hack/local-e2e.sh` is the reusable local run. See the README.

## Related stubs

- [SECURITY.md](SECURITY.md)
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
