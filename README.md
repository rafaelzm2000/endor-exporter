# endor-exporter

Export **SBOMs**, **VEX** documents and **findings** from [Endor Labs](https://www.endorlabs.com) via the REST API.
Inspired by [sboms_exporter](https://github.com/Endor-Solutions-Architecture/sboms_exporter).

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then edit with your API key / secret / namespace
```

Create an API key + secret in the Endor Labs UI (Settings > Access Control > API Keys). A read-only role is enough for findings; SBOM/VEX export needs permission to create AsyncJobs.

## Usage

```bash
python endor_export.py projects                       # list projects
python endor_export.py sbom                           # CycloneDX 1.6 JSON SBOM per project
python endor_export.py sbom --sbom-kind spdx
python endor_export.py vex --cdx-version 1.7
python endor_export.py findings --severity critical,high --category vulnerability
python endor_export.py all -o ./out                   # everything
python endor_export.py sbom --project-name my-app     # single project
```

Output lands in `endor_output/` (`sbom/`, `vex/`, `projects.*`, `findings.*`). Run `--help` for all options.

## Querying individual resources

`-n <namespace>` sets the namespace to query (overrides `ENDOR_NAMESPACE`). By default child namespaces are included; add `--no-traverse` to stay in that one namespace.

```bash
python endor_export.py namespaces                          # namespaces under your tenant
python endor_export.py projects -n my-tenant.team-a --no-traverse   # projects in ONE namespace only
python endor_export.py list -r projects -n my-tenant.team-a --count-only
python endor_export.py list -r package-versions --filter 'meta.name matches "log4j"'
python endor_export.py list -r scan-results --mask uuid,meta.name --filter 'spec.status==STATUS_SUCCESS'
python endor_export.py get -r projects --uuid <uuid>       # one object, full JSON to stdout
```

Resources for `-r`: projects, namespaces, repositories, repository-versions, package-versions, dependency-metadata, findings, scan-results, linter-results, metrics, policies. `list` prints a short table and saves `<resource>.json` / `.csv`.

## How it works

1. `POST /v1/auth/api-key` -> bearer token (auto-refreshed on 401).
2. SBOM/VEX: `POST /v1/namespaces/{ns}/async-jobs` (`TYPE_SBOM` / `TYPE_VEX`), poll until `JOB_STATE_SUCCESS`, download from the signed `report_url` (expires in ~5 min, so it is fetched immediately).
3. Findings/projects: paginated `GET` with `list_parameters.*`, `traverse=true` to include child namespaces.

Failed projects are logged and written to `_failures.json`; the script exits non-zero if any failed.
