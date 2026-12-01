#!/usr/bin/env python3
"""
endor_export.py - Export SBOMs, VEX documents and findings from Endor Labs.

Subcommands
  projects   List projects (name, uuid, namespace) to JSON/CSV
  sbom       Export one SBOM per project (CycloneDX or SPDX)
  vex        Export one VEX (CycloneDX) per project
  findings   Export findings to JSON and/or CSV
  all        projects + sbom + vex + findings

Auth (environment variables or a .env file):
  ENDOR_API_KEY, ENDOR_API_SECRET, ENDOR_NAMESPACE
  ENDOR_API_URL (optional, default https://api.endorlabs.com)

SBOM/VEX exports use the AsyncJob API:
  POST /v1/namespaces/{ns}/async-jobs  -> poll GET .../async-jobs/{uuid}
  -> download from spec.response.{sbom,vex}.report_url (signed URL, ~5 min).
"""

import argparse
import concurrent.futures as cf
import csv
import json
import logging
import os
import re
import sys
import time
from pathlib import Path

import requests

log = logging.getLogger("endor_export")

DEFAULT_API_URL = "https://api.endorlabs.com"
TERMINAL_STATES = {"JOB_STATE_SUCCESS", "JOB_STATE_FAILED", "JOB_STATE_CANCELLED"}

SBOM_KINDS = {"cyclonedx": "SBOM_KIND_CYCLONEDX", "spdx": "SBOM_KIND_SPDX"}
SBOM_FORMATS = {"json": "FORMAT_JSON", "xml": "FORMAT_XML", "tag-value": "FORMAT_TAG_VALUE"}
CDX_VERSIONS = {"1.5": "CYCLONE_DX_SPEC_VERSION_1_5",
                "1.6": "CYCLONE_DX_SPEC_VERSION_1_6",
                "1.7": "CYCLONE_DX_SPEC_VERSION_1_7"}
FILE_EXT = {"json": "json", "xml": "xml", "tag-value": "spdx"}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def load_dotenv(path=".env"):
    """Tiny .env loader (avoids an extra dependency). Existing env vars win."""
    p = Path(path)
    if not p.is_file():
        return
    for line in p.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def safe_name(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")[:150] or "unnamed"


def dig(obj, dotted, default=""):
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


# --------------------------------------------------------------------------- #
# API client
# --------------------------------------------------------------------------- #
class EndorClient:
    def __init__(self, api_url, key, secret, namespace, timeout=60):
        self.api_url = api_url.rstrip("/")
        self.key, self.secret = key, secret
        self.namespace = namespace
        self.timeout = timeout
        self.session = requests.Session()
        self._token = None

    # -- auth --
    def authenticate(self):
        r = requests.post(f"{self.api_url}/v1/auth/api-key",
                          json={"key": self.key, "secret": self.secret},
                          timeout=self.timeout)
        if r.status_code != 200:
            raise SystemExit(f"Authentication failed ({r.status_code}): {r.text[:300]}")
        self._token = r.json()["token"]
        self.session.headers.update({"Authorization": f"Bearer {self._token}",
                                     "Request-Timeout": "60"})
        log.debug("Authenticated")

    # -- low level request with retry / re-auth --
    def request(self, method, path, retries=5, **kw):
        if not self._token:
            self.authenticate()
        url = f"{self.api_url}{path}"
        kw.setdefault("timeout", self.timeout)
        for attempt in range(1, retries + 1):
            try:
                r = self.session.request(method, url, **kw)
            except requests.RequestException as e:
                if attempt == retries:
                    raise
                time.sleep(2 ** attempt)
                log.warning("Network error %s; retry %d/%d", e, attempt, retries)
                continue
            if r.status_code == 401 and attempt < retries:
                self.authenticate()  # token expired
                continue
            if r.status_code in (429, 500, 502, 503, 504) and attempt < retries:
                wait = int(r.headers.get("Retry-After", 2 ** attempt))
                log.warning("HTTP %s on %s; sleeping %ss", r.status_code, path, wait)
                time.sleep(wait)
                continue
            if not r.ok:
                raise RuntimeError(f"{method} {path} -> {r.status_code}: {r.text[:500]}")
            return r
        raise RuntimeError(f"{method} {path} failed after {retries} attempts")

    # -- generic paginated list --
    def list_objects(self, resource, namespace=None, filter_=None, traverse=True,
                     page_size=500, mask=None):
        ns = namespace or self.namespace
        params = {"list_parameters.page_size": page_size,
                  "list_parameters.traverse": str(traverse).lower()}
        if filter_:
            params["list_parameters.filter"] = filter_
        if mask:
            params["list_parameters.mask"] = mask
        while True:
            data = self.request("GET", f"/v1/namespaces/{ns}/{resource}", params=params).json()
            lst = data.get("list", {})
            for obj in lst.get("objects", []):
                yield obj
            token = lst.get("response", {}).get("next_page_token")
            if not token:
                break
            params["list_parameters.page_token"] = token

    # -- async export jobs --
    def run_export_job(self, namespace, job_type, request_body, name,
                       poll_interval=3, max_wait=900):
        key = "sbom" if job_type == "TYPE_SBOM" else "vex"
        body = {"meta": {"name": name},
                "spec": {"type": job_type, "request": {key: request_body}}}
        job = self.request("POST", f"/v1/namespaces/{namespace}/async-jobs", json=body).json()
        uuid = job["uuid"]
        deadline = time.time() + max_wait
        while True:
            job = self.request("GET", f"/v1/namespaces/{namespace}/async-jobs/{uuid}").json()
            state = dig(job, "spec.state")
            if state in TERMINAL_STATES:
                break
            if time.time() > deadline:
                raise TimeoutError(f"Job {uuid} still {state} after {max_wait}s")
            time.sleep(poll_interval)
        if state != "JOB_STATE_SUCCESS":
            raise RuntimeError(f"Job {uuid} ended {state}: {json.dumps(dig(job, 'spec.response', {}))[:300]}")
        return job

    def download(self, url, dest):
        # Signed URL: do NOT send the bearer token to it.
        with requests.get(url, stream=True, timeout=300) as r:
            r.raise_for_status()
            with open(dest, "wb") as f:
                for chunk in r.iter_content(chunk_size=1 << 16):
                    f.write(chunk)


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def fetch_projects(client, args):
    filt = None
    if args.project_name:
        filt = f'meta.name matches "{args.project_name}"'
    projects = list(client.list_objects("projects", filter_=filt, traverse=not args.no_traverse))
    log.info("Found %d project(s)", len(projects))
    return projects


def cmd_projects(client, args, projects=None):
    projects = projects if projects is not None else fetch_projects(client, args)
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = [{"name": dig(p, "meta.name"), "uuid": p.get("uuid"),
             "namespace": dig(p, "tenant_meta.namespace"),
             "platform_source": dig(p, "spec.platform_source"),
             "created": dig(p, "meta.create_time")} for p in projects]
    (out / "projects.json").write_text(json.dumps(projects, indent=2))
    with open(out / "projects.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["name"])
        w.writeheader()
        w.writerows(rows)
    log.info("Wrote %s and projects.csv", out / "projects.json")
    return projects


def export_one(client, project, kind, args, out_dir):
    name = dig(project, "meta.name")
    ns = dig(project, "tenant_meta.namespace") or client.namespace
    params = {"project_uuid": project["uuid"]}
    if args.include_test_deps:
        params["include_test_dependencies"] = True

    if kind == "sbom":
        body = {"kind": SBOM_KINDS[args.sbom_kind],
                "format": SBOM_FORMATS[args.sbom_format],
                "component_type": f"COMPONENT_TYPE_{args.component_type.upper()}",
                "export_parameters": params}
        if args.sbom_kind == "cyclonedx" and args.cdx_version:
            body["cyclonedx_spec_version"] = CDX_VERSIONS[args.cdx_version]
        job_type, ext = "TYPE_SBOM", FILE_EXT[args.sbom_format]
        suffix = args.sbom_kind
    else:
        body = {"format": "FORMAT_JSON",
                "component_type": f"COMPONENT_TYPE_{args.component_type.upper()}",
                "export_parameters": params}
        if args.cdx_version:
            body["cyclonedx_spec_version"] = CDX_VERSIONS[args.cdx_version]
        job_type, ext, suffix = "TYPE_VEX", "json", "vex"

    job = client.run_export_job(ns, job_type, body, f"{kind} export {name}",
                                max_wait=args.job_timeout)
    url = dig(job, f"spec.response.{kind}.report_url")
    if not url:
        raise RuntimeError("Job succeeded but no report_url returned")
    dest = out_dir / f"{safe_name(name)}.{suffix}.{ext}"
    client.download(url, dest)
    return dest


def cmd_export(client, args, kind, projects=None):
    projects = projects if projects is not None else fetch_projects(client, args)
    out_dir = Path(args.output_dir) / kind
    out_dir.mkdir(parents=True, exist_ok=True)
    ok, failed = 0, []
    with cf.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(export_one, client, p, kind, args, out_dir): p for p in projects}
        for fut in cf.as_completed(futs):
            p = futs[fut]
            name = dig(p, "meta.name")
            try:
                dest = fut.result()
                ok += 1
                log.info("[%s] %s -> %s", kind, name, dest.name)
            except Exception as e:  # keep going on per-project failures
                failed.append((name, str(e)))
                log.error("[%s] %s FAILED: %s", kind, name, e)
    log.info("%s export complete: %d ok, %d failed", kind.upper(), ok, len(failed))
    if failed:
        (out_dir / "_failures.json").write_text(json.dumps(failed, indent=2))
    return not failed


FINDING_COLUMNS = [
    ("uuid", "uuid"), ("name", "meta.name"), ("level", "spec.level"),
    ("categories", "spec.finding_categories"), ("tags", "spec.finding_tags"),
    ("project_uuid", "spec.project_uuid"),
    ("package", "spec.target_dependency_package_name"),
    ("version", "spec.target_dependency_version"),
    ("dependency", "spec.target_dependency_name"),
    ("description", "meta.description"), ("namespace", "tenant_meta.namespace"),
    ("created", "meta.create_time"), ("dismissed", "spec.dismiss"),
    ("remediation", "spec.remediation"),
]


def cmd_findings(client, args, projects=None):
    clauses = []
    if args.severity:
        levels = ",".join(f"FINDING_LEVEL_{s.strip().upper()}" for s in args.severity.split(","))
        clauses.append(f"spec.level in [{levels}]")
    if args.category:
        clauses.append(f"spec.finding_categories contains [FINDING_CATEGORY_{args.category.upper()}]")
    if args.project_uuid:
        clauses.append(f"spec.project_uuid=={args.project_uuid}")
    if args.filter:
        clauses.append(f"({args.filter})")
    filt = " and ".join(clauses) or None
    log.info("Findings filter: %s", filt)

    findings = list(client.list_objects("findings", filter_=filt, traverse=not args.no_traverse))
    log.info("Found %d finding(s)", len(findings))

    # Add project name for convenience
    if projects is None:
        projects = list(client.list_objects("projects", traverse=not args.no_traverse,
                                            mask="uuid,meta.name"))
    pname = {p["uuid"]: dig(p, "meta.name") for p in projects}

    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    fmts = args.findings_format
    if "json" in fmts:
        (out / "findings.json").write_text(json.dumps(findings, indent=2))
    if "csv" in fmts:
        with open(out / "findings.csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["project"] + [c[0] for c in FINDING_COLUMNS])
            for fnd in findings:
                row = []
                for _, path in FINDING_COLUMNS:
                    v = dig(fnd, path)
                    row.append(json.dumps(v) if isinstance(v, (list, dict)) else v)
                w.writerow([pname.get(dig(fnd, "spec.project_uuid"), "")] + row)
    log.info("Wrote findings to %s", out)
    return True


# --------------------------------------------------------------------------- #
# Generic resource queries (list / get / namespaces)
# --------------------------------------------------------------------------- #
# CLI name -> REST path segment
RESOURCES = {
    "projects": "projects",
    "namespaces": "namespaces",
    "repositories": "repositories",
    "repository-versions": "repository-versions",
    "package-versions": "package-versions",
    "dependency-metadata": "dependency-metadata",
    "findings": "findings",
    "scan-results": "scan-results",
    "linter-results": "linter-results",
    "metrics": "metrics",
    "policies": "policies",
}


def print_table(objs, limit=50):
    """Compact stdout summary: uuid, name, namespace."""
    rows = [(o.get("uuid", ""), dig(o, "meta.name"), dig(o, "tenant_meta.namespace")) for o in objs]
    if not rows:
        print("(no results)")
        return
    w = max(len(r[1]) for r in rows[:limit])
    for u, n, ns in rows[:limit]:
        print(f"{u:26}  {n:{min(w, 70)}}  {ns}")
    if len(rows) > limit:
        print(f"... and {len(rows) - limit} more (see the saved file)")


def cmd_list(client, args, resource=None):
    resource = resource or args.resource
    if not resource:
        sys.exit("--resource is required for 'list'. Choices: " + ", ".join(RESOURCES))
    objs = list(client.list_objects(RESOURCES[resource], filter_=args.filter,
                                    traverse=not args.no_traverse, mask=args.mask))
    log.info("%s: %d object(s) in namespace %s%s", resource, len(objs), client.namespace,
             "" if args.no_traverse else " (+children)")
    if args.count_only:
        print(len(objs))
        return True
    print_table(objs)
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{resource}.json").write_text(json.dumps(objs, indent=2))
    with open(out / f"{resource}.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["uuid", "name", "namespace", "created", "updated"])
        for o in objs:
            w.writerow([o.get("uuid", ""), dig(o, "meta.name"), dig(o, "tenant_meta.namespace"),
                        dig(o, "meta.create_time"), dig(o, "meta.update_time")])
    log.info("Wrote %s/%s.json and .csv", out, resource)
    return True


def cmd_get(client, args):
    if not (args.resource and args.uuid):
        sys.exit("'get' needs --resource and --uuid")
    r = client.request("GET", f"/v1/namespaces/{client.namespace}/{RESOURCES[args.resource]}/{args.uuid}")
    print(json.dumps(r.json(), indent=2))
    return True


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser():
    p = argparse.ArgumentParser(description="Export SBOM / VEX / findings from Endor Labs",
                                formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    p.add_argument("command", choices=["projects", "namespaces", "list", "get",
                                       "sbom", "vex", "findings", "all"])
    q = p.add_argument_group("Generic query options (list / get)")
    q.add_argument("-r", "--resource", choices=list(RESOURCES), help="Resource kind for list/get")
    q.add_argument("--uuid", help="Object UUID (get)")
    q.add_argument("--mask", help="Comma list of fields to return, e.g. uuid,meta.name")
    q.add_argument("--count-only", action="store_true", help="Print only the number of matches")
    p.add_argument("-o", "--output-dir", default="endor_output")
    p.add_argument("-n", "--namespace", help="Overrides ENDOR_NAMESPACE")
    p.add_argument("--no-traverse", action="store_true",
                   help="Do not include child namespaces")
    p.add_argument("--project-name", help="Only projects whose name matches this string")
    p.add_argument("--project-uuid", help="(findings) only this project")
    p.add_argument("--workers", type=int, default=4, help="Parallel export jobs")
    p.add_argument("--job-timeout", type=int, default=900, help="Seconds to wait per export job")
    p.add_argument("-v", "--verbose", action="store_true")

    g = p.add_argument_group("SBOM / VEX options")
    g.add_argument("--sbom-kind", choices=list(SBOM_KINDS), default="cyclonedx")
    g.add_argument("--sbom-format", choices=list(SBOM_FORMATS), default="json")
    g.add_argument("--cdx-version", choices=list(CDX_VERSIONS), default="1.6")
    g.add_argument("--component-type", choices=["application", "library"], default="application")
    g.add_argument("--include-test-deps", action="store_true")

    f = p.add_argument_group("Findings options")
    f.add_argument("--severity", help="Comma list: critical,high,medium,low")
    f.add_argument("--category", help="e.g. vulnerability, secrets, sast, license_risk, malware")
    f.add_argument("--filter", help="Raw Endor filter expression, ANDed with the others")
    f.add_argument("--findings-format", nargs="+", choices=["json", "csv"], default=["json", "csv"])
    return p


def main():
    load_dotenv()
    args = build_parser().parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    key = os.environ.get("ENDOR_API_KEY")
    secret = os.environ.get("ENDOR_API_SECRET")
    ns = args.namespace or os.environ.get("ENDOR_NAMESPACE")
    missing = [n for n, v in (("ENDOR_API_KEY", key), ("ENDOR_API_SECRET", secret),
                              ("ENDOR_NAMESPACE", ns)) if not v]
    if missing:
        sys.exit(f"Missing: {', '.join(missing)} (set env vars or .env file)")

    client = EndorClient(os.environ.get("ENDOR_API_URL", DEFAULT_API_URL), key, secret, ns)
    client.authenticate()

    ok = True
    if args.command == "projects":
        cmd_projects(client, args)
    elif args.command == "namespaces":
        ok = cmd_list(client, args, "namespaces")
    elif args.command == "list":
        ok = cmd_list(client, args)
    elif args.command == "get":
        ok = cmd_get(client, args)
    elif args.command in ("sbom", "vex"):
        ok = cmd_export(client, args, args.command)
    elif args.command == "findings":
        ok = cmd_findings(client, args)
    else:  # all
        projects = cmd_projects(client, args)
        ok &= cmd_export(client, args, "sbom", projects)
        ok &= cmd_export(client, args, "vex", projects)
        ok &= cmd_findings(client, args, projects)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
