# InvSec CLI

InvSec is local-first security audit tooling for engineering teams. This initial release scaffold contains the installable `invsec` command, a multilingual catalogue and the versioned batch format for sharing sanitized observations.

## Try the current CLI

Use Python 3.11 or newer. From a checkout, run:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
invsec --version
invsec topics --lang pt-BR
python -m unittest discover -s tests -v
```

PowerShell users can activate the environment with `.venv\Scripts\Activate.ps1`. English (`en`), Brazilian Portuguese (`pt-BR`) and Spanish (`es`) are supported by the catalogue. Listing topics runs locally without an InvSec account.

## Audit roadmap

| Audit topic | Initial control | Stage |
|---|---|---|
| Transport security | Verify the configured TLS mode against the selected policy | Planned |
| DNS hygiene | Correlate an in-scope DNS reference with a complete inventory of cloud origins | Planned |

The next milestone adds read-only collectors and one local CSV per selected topic. Publishing observations to a hosted organization will be an explicit, optional mode. Cloud credentials stay in the customer environment. Values of credentials and other secrets are excluded before logging or serialization.

## Public contract

The [batch schema](src/invsec/data/observation-batch.v1.schema.json) is the canonical v1 contract. The [example batch](examples/observation-batch.v1.json) contains synthetic identifiers and includes an incomplete observation. The HTTP path and the executor's authorization bind a batch to a run. Only fields in the schema are accepted. Result codes are stable across languages.

Published releases will bundle the corresponding catalogue and schema. The repository's source-install command works for this development version.

## License

[Apache License 2.0](LICENSE).
