"""
SecPulse CLI — orchestrates the full pipeline:

  recon (Go) -> pentest checks (Python) -> cloud audit -> bug chaining ->
  PoC report -> SOC detection -> LLM triage, with an optional --retest mode.

Safe mode: --target defaults to http://127.0.0.1:8080 and every active module
enforces the host allowlist.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from typing import Any

from . import __version__
from . import cloud_audit, chainer, reporter, retester, soc_detector, llm_triage
from .scanner import Scanner, TargetNotAllowed
from .schemas import DEFAULT_ALLOWLIST

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULT_REPORTS = os.path.join(_ROOT, "reports")
_DEFAULT_CONFIGS = os.path.join(_ROOT, "demo_target", "configs")


def _eprint(*a: Any) -> None:
    print(*a, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- #
# Recon (Go) integration
# --------------------------------------------------------------------------- #
def run_recon(target: str, recon_bin: str | None, timeout: int = 60) -> dict:
    """
    Run the Go recon binary if available; otherwise return an empty recon doc.
    The pipeline degrades gracefully so the Python side is always runnable.
    """
    candidates = []
    if recon_bin:
        candidates.append(recon_bin)
    candidates += [
        shutil.which("secpulse-recon") or "",
        os.path.join(_ROOT, "bin", "secpulse-recon"),
        os.path.join(_ROOT, "secpulse-recon"),
        "/usr/local/bin/secpulse-recon",
    ]
    binary = next((c for c in candidates if c and os.path.exists(c)), None)
    if not binary:
        # Try `go run` as a fallback if Go is present.
        go = shutil.which("go")
        src = os.path.join(_ROOT, "cmd", "secpulse-recon")
        if go and os.path.isdir(src):
            try:
                proc = subprocess.run(
                    [go, "run", ".", "--target", target],
                    cwd=src, capture_output=True, text=True, timeout=timeout,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return json.loads(proc.stdout)
                _eprint(f"[recon] go run failed: {proc.stderr[:400]}")
            except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
                _eprint(f"[recon] fallback error: {exc}")
        _eprint("[recon] no recon binary found; continuing without recon findings")
        return {"tool": "secpulse-recon", "target": target, "endpoints": [], "findings": [], "ports": []}

    try:
        proc = subprocess.run(
            [binary, "--target", target],
            capture_output=True, text=True, timeout=timeout,
        )
        if proc.returncode != 0:
            _eprint(f"[recon] exited {proc.returncode}: {proc.stderr[:400]}")
            return {"tool": "secpulse-recon", "target": target, "endpoints": [], "findings": [], "ports": []}
        return json.loads(proc.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        _eprint(f"[recon] error: {exc}")
        return {"tool": "secpulse-recon", "target": target, "endpoints": [], "findings": [], "ports": []}


# --------------------------------------------------------------------------- #
# Attack-technique extraction for the coverage matrix
# --------------------------------------------------------------------------- #
def attacks_from_findings(findings: list[dict], recon: dict) -> list[str]:
    attacks: set[str] = set()
    for f in findings:
        if f.get("attack_id"):
            attacks.add(f["attack_id"])
    # Recon implies scanning + injection attempts were made.
    attacks.add("ATT-SCAN")
    for rf in recon.get("findings", []):
        cat = rf.get("category")
        if cat == "injection" and "SQLI" in rf.get("id", ""):
            attacks.add("ATT-SQLI")
        elif cat == "injection" and "XSS" in rf.get("id", ""):
            attacks.add("ATT-XSS")
    # Brute force is always attempted by the SOC generator phase (login spam).
    attacks.add("ATT-BRUTE")
    return sorted(attacks)


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #
def run_pipeline(args: argparse.Namespace) -> int:
    os.makedirs(args.reports, exist_ok=True)
    allowlist = DEFAULT_ALLOWLIST + tuple(args.allow_host or ())

    # --- Retest mode -------------------------------------------------------
    if args.retest:
        prev = retester.load_previous_findings(os.path.join(args.reports, "latest_report.json"))
        if not prev:
            _eprint("[retest] no previous report found; run a full scan first.")
            return 3
        try:
            result = retester.retest(args.target, prev, allowlist=allowlist)
        except TargetNotAllowed as exc:
            _eprint(f"[retest] {exc}")
            return 2
        with open(os.path.join(args.reports, "retest_report.json"), "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
        with open(os.path.join(args.reports, "retest_report.md"), "w", encoding="utf-8") as fh:
            fh.write(retester.render_markdown(result))
        s = result["summary"]
        print(f"[retest] fixed={s['fixed']} still_vulnerable={s['still_vulnerable']} "
              f"retested={s['retested']}")
        return 0 if s["still_vulnerable"] == 0 else 1

    # --- Full scan ---------------------------------------------------------
    _eprint(f"[secpulse] target={args.target} (safe-mode allowlist={allowlist})")

    recon = run_recon(args.target, args.recon_bin)
    findings: list[dict] = list(recon.get("findings", []))

    if not args.no_active:
        try:
            scanner = Scanner(args.target, allowlist=allowlist)
            findings.extend(scanner.run_all())
        except TargetNotAllowed as exc:
            _eprint(f"[scanner] {exc}")
            return 2

    if not args.no_cloud:
        findings.extend(cloud_audit.audit_directory(args.configs))

    # Bug chaining.
    chains = chainer.correlate(findings)

    # PoC report (sanitized).
    report = reporter.build_report(
        args.target, findings, chains, recon=recon,
        meta={"secpulse_version": __version__, "patched_hint": args.target},
    )
    reporter.write_json(report, os.path.join(args.reports, "latest_report.json"))
    reporter.write_markdown(report, os.path.join(args.reports, "latest_report.md"))

    # SOC detection.
    log_path = args.logs or os.path.join(_ROOT, "demo_target", "logs", "access.jsonl")
    events = soc_detector.parse_logs(log_path) if os.path.isfile(log_path) else []
    alerts = soc_detector.run_detections(events)
    attacks_run = attacks_from_findings(findings, recon)
    matrix = soc_detector.coverage_matrix(attacks_run, alerts)
    with open(os.path.join(args.reports, "soc_alerts.json"), "w", encoding="utf-8") as fh:
        json.dump({"alerts": alerts, "coverage": matrix}, fh, indent=2)
    with open(os.path.join(args.reports, "soc_coverage.md"), "w", encoding="utf-8") as fh:
        fh.write(soc_detector.render_coverage_md(matrix))

    # LLM triage (with deterministic fallback + cross-check).
    triage = llm_triage.triage(findings, chains, matrix)
    with open(os.path.join(args.reports, "triage.json"), "w", encoding="utf-8") as fh:
        json.dump(triage, fh, indent=2)

    # Console summary.
    s = report["summary"]
    print(f"[secpulse] findings={s['total_findings']} chains={s['attack_chains']} "
          f"alerts={len(alerts)} detection_rate={matrix['totals']['detection_rate'] * 100:.0f}% "
          f"triage_provider={triage.get('_meta', {}).get('provider', 'none')}")
    print(f"[secpulse] reports written to {args.reports}/")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secpulse",
        description="SecPulse — lab-scoped recon/pentest/SOC toolkit (safe mode by default).",
    )
    p.add_argument("--target", default="http://127.0.0.1:8080",
                   help="target base URL (default safe-mode: http://127.0.0.1:8080)")
    p.add_argument("--allow-host", action="append", default=[],
                   help="add an explicitly authorized host to the allowlist (repeatable)")
    p.add_argument("--reports", default=_DEFAULT_REPORTS, help="reports output directory")
    p.add_argument("--configs", default=_DEFAULT_CONFIGS, help="config directory for cloud audit")
    p.add_argument("--logs", default="", help="path to JSONL logs for SOC detection")
    p.add_argument("--recon-bin", default="", help="path to the Go recon binary")
    p.add_argument("--retest", action="store_true", help="retest previously-failing checks only")
    p.add_argument("--no-active", action="store_true", help="skip active HTTP pentest checks")
    p.add_argument("--no-cloud", action="store_true", help="skip static cloud/config audit")
    p.add_argument("--version", action="version", version=f"SecPulse {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run_pipeline(args)
    except KeyboardInterrupt:
        _eprint("\n[secpulse] interrupted")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
