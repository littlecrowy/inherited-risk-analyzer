# Inherited Supply Chain Risk Report: `C:\Users\klein\.gemini\antigravity\scratch\inherited-risk-analyzer\scan_targets\darnit`

## Direct vs. Transitive (Inherited) Summary

| Tier | Components | Scorecard Coverage | Mean Scorecard | Min Scorecard | OSV Coverage | Known OSV Vulns |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct (depth = 1) | 9 | 2/9 | 7.05 | 6.8 | 9/9 | 0 |
| Transitive (depth >= 2) | 115 | 69/115 | 6.4 | 3.1 | 115/115 | 84 |

- **Inherited Risk Gap (Direct Mean - Transitive Min):** `3.95`

## Component Breakdown

| Component | Version | Tier | Depth | GitHub Repo | Scorecard | OSV Vulns |
| --- | --- | --- | ---: | --- | ---: | ---: |
| `annotated-types` | `0.7.0` | TRANSITIVE | 4 | `annotated-types/annotated-types` | 5.2 | 0 |
| `anthropic` | `2.14.0` | TRANSITIVE | 4 | `anthropics/anthropic-sdk-python` | N/A (HTTP 404) | 0 |
| `anyio` | `4.14.2` | TRANSITIVE | 3 | `agronholm/anyio` | 5.4 | 0 |
| `attrs` | `26.1.0` | TRANSITIVE | 5 | `python-attrs/attrs` | 8.4 | 0 |
| `cel-python` | `0.5.0` | TRANSITIVE | 3 | `-` | N/A (no repo) | 0 |
| `certifi` | `2026.11.20` | TRANSITIVE | 5 | `certifi/python-certifi` | N/A (HTTP 404) | 0 |
| `cffi` | `2.0.0` | TRANSITIVE | 4 | `python-cffi/cffi` | 5.0 | 0 |
| `cfgv` | `3.5.0` | TRANSITIVE | 3 | `asottile/cfgv` | 4.0 | 0 |
| `charset-normalizer` | `3.4.6` | TRANSITIVE | 5 | `jawah/charset_normalizer` | 9.0 | 0 |
| `claude-agent-sdk` | `0.2.134` | TRANSITIVE | 2 | `anthropics/claude-agent-sdk-python` | N/A (HTTP 404) | 0 |
| `click` | `8.3.1` | TRANSITIVE | 2 | `pallets/click` | N/A (HTTP 404) | 0 |
| `colorama` | `0.4.6` | TRANSITIVE | 3 | `tartley/colorama` | 4.1 | 0 |
| `coverage` | `7.13.5` | TRANSITIVE | 3 | `coveragepy/coveragepy` | N/A (HTTP 404) | 0 |
| `cryptography` | `50.0.2` | TRANSITIVE | 3 | `pyca/cryptography` | 8.5 | 0 |
| `darnit-amber` | `0.1.1` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `darnit-baseline` | `0.1.1` | TRANSITIVE | 2 | `kusari-oss/darnit` | N/A (HTTP 404) | 0 |
| `darnit-core` | `0.1.1` | TRANSITIVE | 2 | `kusari-oss/darnit` | N/A (HTTP 404) | 0 |
| `darnit-csl` | `0.1.0` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `darnit-gittuf` | `0.1.1` | TRANSITIVE | 2 | `kusari-oss/darnit` | N/A (HTTP 404) | 0 |
| `darnit-hello` | `0.1.0` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `darnit-mcp` | `0.1.1` | DIRECT | 1 | `kusari-oss/darnit` | N/A (HTTP 404) | 0 |
| `darnit-reproducibility` | `0.1.1` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `darnit-testchecks` | `0.1.0` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `distlib` | `0.4.0` | TRANSITIVE | 4 | `pypa/distlib` | N/A (HTTP 404) | 0 |
| `dnspython` | `2.9.2` | TRANSITIVE | 5 | `rthalley/dnspython` | 6.0 | 0 |
| `docstring-parser` | `0.18.0` | TRANSITIVE | 5 | `rr-/docstring_parser` | 4.6 | 0 |
| `email-validator` | `2.3.0` | TRANSITIVE | 4 | `-` | N/A (no repo) | 0 |
| `filelock` | `3.25.2` | TRANSITIVE | 4 | `tox-dev/filelock` | 8.6 | 36 |
| `genai-prices` | `0.2.5` | TRANSITIVE | 4 | `pydantic/genai-prices` | N/A (HTTP 404) | 0 |
| `google-re2` | `1.1.20251105` | TRANSITIVE | 4 | `google/re2` | 6.2 | 0 |
| `griffelib` | `2.1.0` | TRANSITIVE | 4 | `mkdocstrings/griffe` | N/A (HTTP 404) | 0 |
| `h11` | `0.16.0` | TRANSITIVE | 5 | `-` | N/A (no repo) | 0 |
| `httpcore2` | `2.16.2` | TRANSITIVE | 4 | `pydantic/httpx2` | N/A (HTTP 404) | 0 |
| `httpcore` | `1.0.9` | TRANSITIVE | 5 | `encode/httpcore` | 4.7 | 0 |
| `httpx-sse` | `0.4.3` | TRANSITIVE | 4 | `florimondmanca/httpx-sse` | N/A (HTTP 404) | 0 |
| `httpx2-jsfetch` | `1.0` | TRANSITIVE | 4 | `-` | N/A (no repo) | 0 |
| `httpx2` | `2.16.2` | TRANSITIVE | 3 | `pydantic/httpx2` | N/A (HTTP 404) | 0 |
| `httpx` | `0.28.1` | TRANSITIVE | 4 | `encode/httpx` | 5.6 | 0 |
| `id` | `1.6.1` | TRANSITIVE | 4 | `di/id` | 7.2 | 0 |
| `identify` | `2.6.18` | TRANSITIVE | 3 | `pre-commit/identify` | 5.8 | 0 |
| `idna` | `3.18` | TRANSITIVE | 4 | `kjd/idna` | 8.7 | 0 |
| `in-toto-attestation` | `0.9.3` | TRANSITIVE | 3 | `in-toto/attestation` | N/A (HTTP 404) | 0 |
| `iniconfig` | `2.3.0` | TRANSITIVE | 3 | `pytest-dev/iniconfig` | N/A (HTTP 404) | 0 |
| `jinja2` | `3.1.6` | TRANSITIVE | 3 | `pallets/jinja` | N/A (HTTP 404) | 0 |
| `jiter` | `0.16.0` | TRANSITIVE | 3 | `pydantic/jiter` | N/A (HTTP 404) | 0 |
| `jmespath` | `1.1.0` | TRANSITIVE | 4 | `jmespath/jmespath.py` | 5.7 | 0 |
| `jsonschema-specifications` | `2025.9.1` | TRANSITIVE | 5 | `python-jsonschema/jsonschema-specifications` | 4.9 | 0 |
| `jsonschema` | `4.26.0` | TRANSITIVE | 4 | `python-jsonschema/jsonschema` | 7.7 | 0 |
| `lark` | `1.3.1` | TRANSITIVE | 4 | `lark-parser/lark` | 5.3 | 0 |
| `librt` | `0.8.1` | TRANSITIVE | 2 | `mypyc/librt` | N/A (HTTP 404) | 0 |
| `logfire-api` | `4.40.0` | TRANSITIVE | 5 | `-` | N/A (no repo) | 0 |
| `markdown-it-py` | `4.0.0` | TRANSITIVE | 5 | `executablebooks/markdown-it-py` | 6.7 | 0 |
| `markupsafe` | `3.0.3` | TRANSITIVE | 4 | `pallets/markupsafe` | 7.3 | 0 |
| `mcp` | `1.30.0` | TRANSITIVE | 3 | `modelcontextprotocol/python-sdk` | N/A (HTTP 404) | 0 |
| `mdurl` | `0.1.2` | TRANSITIVE | 6 | `executablebooks/mdurl` | 3.4 | 0 |
| `mypy-extensions` | `1.1.0` | TRANSITIVE | 2 | `python/mypy_extensions` | 6.2 | 0 |
| `mypy` | `1.20.0` | DIRECT | 1 | `python/mypy` | 6.8 | 0 |
| `nodeenv` | `1.10.0` | TRANSITIVE | 3 | `-` | N/A (no repo) | 0 |
| `openai` | `3.60.0` | TRANSITIVE | 2 | `openai/openai-python` | 7.9 | 0 |
| `opentelemetry-api` | `1.45.2` | TRANSITIVE | 4 | `open-telemetry/opentelemetry-python` | 8.0 | 0 |
| `packaging` | `26.0` | TRANSITIVE | 3 | `pypa/packaging` | 8.8 | 0 |
| `pathspec` | `1.0.4` | TRANSITIVE | 2 | `cpburnz/python-pathspec` | N/A (HTTP 404) | 0 |
| `pendulum` | `3.2.0` | TRANSITIVE | 4 | `sdispater/pendulum` | 5.5 | 0 |
| `platformdirs` | `4.9.4` | TRANSITIVE | 4 | `tox-dev/platformdirs` | 8.1 | 0 |
| `pluggy` | `1.6.0` | TRANSITIVE | 3 | `pytest-dev/pluggy` | 7.4 | 0 |
| `pre-commit` | `4.5.1` | TRANSITIVE | 2 | `pre-commit/pre-commit` | 4.5 | 0 |
| `protobuf` | `7.34.1` | TRANSITIVE | 4 | `-` | N/A (no repo) | 0 |
| `pyasn1` | `0.6.3` | TRANSITIVE | 4 | `pyasn1/pyasn1` | 5.9 | 10 |
| `pycparser` | `3.0` | TRANSITIVE | 5 | `eliben/pycparser` | 6.2 | 0 |
| `pydantic-ai-slim` | `2.75.0` | TRANSITIVE | 3 | `pydantic/pydantic-ai` | N/A (HTTP 404) | 0 |
| `pydantic-core` | `2.41.5` | TRANSITIVE | 4 | `pydantic/pydantic` | 6.8 | 0 |
| `pydantic-core` | `2.50.5` | TRANSITIVE | 4 | `pydantic/pydantic` | 6.8 | 0 |
| `pydantic-graph` | `2.75.0` | TRANSITIVE | 4 | `pydantic/pydantic-ai` | N/A (HTTP 404) | 0 |
| `pydantic-settings` | `2.16.3` | TRANSITIVE | 4 | `pydantic/pydantic-settings` | N/A (HTTP 404) | 0 |
| `pydantic` | `2.12.5` | TRANSITIVE | 3 | `pydantic/pydantic` | 6.8 | 0 |
| `pydantic` | `2.14.4` | TRANSITIVE | 3 | `pydantic/pydantic` | 6.8 | 0 |
| `pygments` | `2.20.0` | TRANSITIVE | 3 | `pygments/pygments` | 5.2 | 0 |
| `pyjwt` | `2.15.1` | TRANSITIVE | 4 | `jpadilla/pyjwt` | 8.0 | 0 |
| `pyopenssl` | `26.4.0` | TRANSITIVE | 4 | `pyca/pyopenssl` | 6.7 | 0 |
| `pytest-asyncio` | `1.3.0` | DIRECT | 1 | `pytest-dev/pytest-asyncio` | 7.3 | 0 |
| `pytest-cov` | `7.1.0` | TRANSITIVE | 2 | `pytest-dev/pytest-cov` | 5.3 | 0 |
| `pytest` | `9.0.2` | TRANSITIVE | 2 | `pytest-dev/pytest` | 7.9 | 2 |
| `python-dateutil` | `2.9.0.post0` | TRANSITIVE | 3 | `dateutil/dateutil` | 6.6 | 0 |
| `python-discovery` | `1.2.1` | TRANSITIVE | 4 | `tox-dev/python-discovery` | 8.2 | 0 |
| `python-dotenv` | `1.2.2` | TRANSITIVE | 5 | `theskumar/python-dotenv` | 6.5 | 0 |
| `python-multipart` | `0.0.34` | TRANSITIVE | 4 | `Kludex/python-multipart` | N/A (HTTP 404) | 0 |
| `pywin32` | `311` | TRANSITIVE | 4 | `mhammond/pywin32` | 4.5 | 0 |
| `pyyaml` | `6.0.3` | TRANSITIVE | 3 | `yaml/pyyaml` | 5.1 | 0 |
| `referencing` | `0.37.0` | TRANSITIVE | 5 | `python-jsonschema/referencing` | 7.4 | 0 |
| `regex` | `2026.9.29` | TRANSITIVE | 5 | `mrabarnett/mrab-regex` | 4.9 | 0 |
| `requests` | `2.33.1` | TRANSITIVE | 4 | `psf/requests` | 7.7 | 0 |
| `rfc3161-client` | `1.0.9` | TRANSITIVE | 4 | `trailofbits/rfc3161-client` | N/A (HTTP 404) | 0 |
| `rfc8785` | `0.1.4` | TRANSITIVE | 4 | `trailofbits/rfc8785.py` | N/A (HTTP 404) | 0 |
| `rich` | `14.3.3` | TRANSITIVE | 4 | `Textualize/rich` | 6.4 | 0 |
| `rpds-py` | `0.30.0` | TRANSITIVE | 5 | `crate-py/rpds` | N/A (HTTP 404) | 0 |
| `ruamel-yaml` | `0.19.1` | TRANSITIVE | 3 | `-` | N/A (no repo) | 0 |
| `ruff` | `0.15.8` | TRANSITIVE | 2 | `astral-sh/ruff` | N/A (HTTP 404) | 0 |
| `securesystemslib` | `1.3.1` | TRANSITIVE | 5 | `secure-systems-lab/securesystemslib` | 7.6 | 0 |
| `sigstore-models` | `0.0.6` | TRANSITIVE | 4 | `astral-sh/sigstore-models` | N/A (HTTP 404) | 0 |
| `sigstore-rekor-types` | `0.0.18` | TRANSITIVE | 4 | `trailofbits/sigstore-rekor-types` | N/A (HTTP 404) | 0 |
| `sigstore` | `4.5.0` | TRANSITIVE | 3 | `sigstore/sigstore-python` | 8.5 | 0 |
| `six` | `1.17.0` | TRANSITIVE | 4 | `benjaminp/six` | 3.7 | 0 |
| `skills-ref` | `0.1.1` | DIRECT | 1 | `anthropics/agentskills` | N/A (HTTP 404) | 0 |
| `sniffio` | `1.3.1` | TRANSITIVE | 3 | `python-trio/sniffio` | 4.0 | 0 |
| `sse-starlette` | `3.3.4` | TRANSITIVE | 4 | `sysid/sse-starlette` | 4.4 | 0 |
| `starlette` | `1.10.0` | TRANSITIVE | 4 | `Kludex/starlette` | N/A (HTTP 404) | 0 |
| `strictyaml` | `1.7.3` | TRANSITIVE | 2 | `crdoconnor/strictyaml` | 3.1 | 0 |
| `syrupy` | `5.2.0` | DIRECT | 1 | `syrupy-project/syrupy` | N/A (HTTP 404) | 0 |
| `tiktoken` | `0.14.0` | TRANSITIVE | 4 | `openai/tiktoken` | 4.1 | 0 |
| `tomli` | `2.4.1` | TRANSITIVE | 4 | `hukkin/tomli` | 7.0 | 0 |
| `tree-sitter-language-pack` | `1.5.0` | TRANSITIVE | 3 | `xberg-io/tree-sitter-language-pack` | N/A (HTTP 404) | 0 |
| `tree-sitter` | `0.25.2` | TRANSITIVE | 3 | `tree-sitter/py-tree-sitter` | 4.6 | 0 |
| `truststore` | `0.10.5` | TRANSITIVE | 4 | `sethmlarson/truststore` | 7.4 | 0 |
| `tuf` | `6.0.0` | TRANSITIVE | 4 | `theupdateframework/python-tuf` | 8.6 | 1 |
| `typing-extensions` | `4.15.0` | TRANSITIVE | 2 | `python/typing_extensions` | 8.7 | 0 |
| `typing-extensions` | `4.16.0` | TRANSITIVE | 2 | `python/typing_extensions` | 8.7 | 0 |
| `typing-inspection` | `0.4.2` | TRANSITIVE | 4 | `pydantic/typing-inspection` | N/A (HTTP 404) | 0 |
| `typing-inspection` | `0.4.5` | TRANSITIVE | 4 | `pydantic/typing-inspection` | N/A (HTTP 404) | 0 |
| `tzdata` | `2025.3` | TRANSITIVE | 5 | `python/tzdata` | 6.9 | 0 |
| `urllib3` | `2.8.0` | TRANSITIVE | 3 | `urllib3/urllib3` | 8.7 | 0 |
| `uvicorn` | `0.42.0` | TRANSITIVE | 4 | `Kludex/uvicorn` | N/A (HTTP 404) | 0 |
| `virtualenv` | `21.2.0` | TRANSITIVE | 3 | `pypa/virtualenv` | 7.9 | 35 |
| `vulture` | `2.16` | TRANSITIVE | 2 | `jendrikseipp/vulture` | 3.6 | 0 |
| `zizmor` | `1.33.1` | DIRECT | 1 | `zizmorcore/zizmor` | N/A (HTTP 404) | 0 |
