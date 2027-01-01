from __future__ import annotations

import argparse
import io
import os
import sys
from pathlib import Path

from .baseline import (
    BaselineError,
    apply_baseline,
    format_update_summary,
    load_baseline,
    rematch_baseline,
    write_baseline,
)
from .cache import ScanCache
from .changed import ChangedError, filter_to_roots, list_changed_solidity
from .checkstyle import format_checkstyle
from .config import ConfigError, apply_config, find_and_load_config, load_config
from .csvout import format_csv
from .filters import (
    FilterError,
    apply_filters,
    parse_codes,
    parse_confidence,
    parse_fail_on,
    parse_severity,
    should_fail,
    split_by_confidence,
)
from .gitlab import format_gitlab
from .groupby import GroupByError, format_grouped_text, parse_group_by
from .junit import format_junit
from .limits import MaxFindingsError, cap_findings, format_cap_note, parse_max_findings
from .markdown import format_markdown
from .ndjson import format_ndjson
from .report import format_github_annotations, format_html, format_summary
from .rules import confidence_of, format_explain, format_rule_list, get_rule
from .sarif import format_sarif
from .scanner import Finding, format_timings, scan_paths
from .sonarqube import format_sonarqube
from .sort import SortError, parse_sort, sort_findings
from .suggest import (
    DEFAULT_LOCAL_URL,
    LocalModelSuggester,
    SuggestError,
    attach_hints,
    builtin_catalog,
    load_catalog,
    with_overrides,
)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="sibaudit",
        description="Scan Solidity (.sol) files for a few risky patterns (educational).",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help=(
            "Files or directories to scan (default: current directory). "
            "A Foundry or Hardhat project directory is scanned via src/ and contracts/."
        ),
    )
    parser.add_argument(
        "--format",
        choices=[
            "text",
            "json",
            "summary",
            "github",
            "sarif",
            "markdown",
            "junit",
            "gitlab",
            "sonarqube",
            "csv",
            "ndjson",
            "checkstyle",
        ],
        default="text",
        help=(
            "Output format: 'text' (default), 'json' (newline-delimited objects), "
            "'summary', 'github' (Actions workflow annotations), 'sarif' "
            "(SARIF 2.1.0 for code scanning upload), 'markdown' (PR comment or "
            "job summary, grouped by severity), 'junit' (JUnit XML for CI "
            "test reports), 'gitlab' (GitLab Code Quality JSON for merge "
            "request widgets), 'sonarqube' (generic issue import JSON "
            "for SonarQube), 'csv' (one row per finding for spreadsheets), "
            "'ndjson' (one compact JSON finding per line with a fixed schema "
            "and fingerprint, for log pipelines), or 'checkstyle' (Checkstyle "
            "XML for Jenkins and other XML-based CI tools)."
        ),
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help=(
            "Write the formatted report to FILE instead of stdout (for example a CI "
            "artifact). If omitted, SIBAUDIT_OUTPUT is read."
        ),
    )
    parser.add_argument(
        "--include",
        action="append",
        default=[],
        metavar="GLOB",
        help="Only scan files matching this glob (repeatable), e.g. --include 'src/*'.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Skip files matching this glob (repeatable); wins over --include.",
    )
    parser.add_argument(
        "--changed-since",
        metavar="REF",
        default=None,
        help=(
            "Only scan Solidity files git reports as changed against REF "
            "(for example HEAD~1 or origin/main). Untracked .sol files are included. "
            "Path arguments still limit which of those files are scanned."
        ),
    )
    parser.add_argument(
        "--cache",
        metavar="FILE",
        default=None,
        help=(
            "Reuse findings for files whose content has not changed since the last "
            "run, stored in FILE (for example .sibaudit-cache.json). Upgrading or "
            "editing rules resets it. If omitted, SIBAUDIT_CACHE is read."
        ),
    )
    parser.add_argument(
        "--config",
        metavar="FILE",
        default=None,
        help=(
            "TOML config that enables, disables, or sets severity of rules. "
            "Default: nearest sibaudit.toml or [tool.sibaudit] in pyproject.toml."
        ),
    )
    parser.add_argument(
        "--min-severity",
        metavar="LEVEL",
        default=None,
        help="Hide findings below this severity (LOW, MEDIUM, or HIGH).",
    )
    parser.add_argument(
        "--min-confidence",
        metavar="LEVEL",
        default=None,
        help=(
            "Hide findings from rules below this confidence (default: MEDIUM). LOW also "
            "shows style rules. A rule named in --only or in the config is always shown."
        ),
    )
    parser.add_argument(
        "--only",
        action="append",
        default=[],
        metavar="CODE",
        help="Only report these rule codes (repeatable, comma-separated).",
    )
    parser.add_argument(
        "--except",
        dest="except_codes",
        action="append",
        default=[],
        metavar="CODE",
        help="Skip these rule codes (repeatable, comma-separated).",
    )
    parser.add_argument(
        "--html-report",
        metavar="FILE",
        default=None,
        help=(
            "Also write a self-contained HTML summary of the reported findings to FILE "
            "(for example a CI artifact). Normal output still goes to stdout."
        ),
    )
    parser.add_argument(
        "--fail-on",
        metavar="LEVEL",
        default=None,
        help=(
            "Exit 1 only when a reported finding is at or above LEVEL (LOW, MEDIUM, "
            "HIGH); 'never' always exits 0. Default 'any': exit 1 on any finding."
        ),
    )
    parser.add_argument(
        "--baseline",
        metavar="FILE",
        default=None,
        help="JSON file of known findings to suppress (file, line, and rule code).",
    )
    parser.add_argument(
        "--write-baseline",
        metavar="FILE",
        default=None,
        help="Write a JSON snapshot of current findings (before --baseline filtering).",
    )
    parser.add_argument(
        "--update-baseline",
        metavar="FILE",
        default=None,
        help=(
            "Refresh FILE in place: keep known findings (and follow them if they "
            "moved), drop issues that are gone, and leave new findings unrecorded "
            "so they still fail the scan. Implies --baseline FILE."
        ),
    )
    parser.add_argument(
        "--explain",
        metavar="CODE",
        default=None,
        help="Print why a rule matters plus a flagged and a fixed example, then exit.",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List every rule code with its severity and title, then exit.",
    )
    parser.add_argument(
        "--suggest",
        action="store_true",
        help=(
            "Attach a local fix hint to each finding from the built-in catalog. "
            "Works fully offline; nothing is sent over the network."
        ),
    )
    parser.add_argument(
        "--suggest-catalog",
        metavar="FILE",
        default=None,
        help=(
            "JSON object mapping rule codes to custom hints. Implies --suggest. "
            "Overrides the built-in catalog for those codes."
        ),
    )
    parser.add_argument(
        "--suggest-cmd",
        metavar="CMD",
        default=None,
        help=(
            "Optional local command. Each finding is written as one JSON object "
            "on stdin; the first non-empty stdout line becomes the hint. If the "
            "command fails or times out, the catalog hint is used instead. "
            "Implies --suggest."
        ),
    )
    parser.add_argument(
        "--suggest-backend",
        choices=["catalog", "local-llm"],
        default="catalog",
        help=(
            "Where suggestions come from: 'catalog' (default, built-in or "
            "--suggest-catalog hints) or 'local-llm' (a model served on this "
            "machine; falls back to the catalog)."
        ),
    )
    parser.add_argument(
        "--llm-model",
        metavar="NAME",
        default=None,
        help="Model name for --suggest-backend local-llm.",
    )
    parser.add_argument(
        "--llm-url",
        metavar="URL",
        default=None,
        help="Loopback URL of the local model server (default: http://127.0.0.1:11434).",
    )
    parser.add_argument(
        "--timings",
        action="store_true",
        help=(
            "Print per-rule detector time to stderr after the scan, to spot slow "
            "rules on large repos. Cached files are not included."
        ),
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        default=None,
        help=(
            "Print the per-severity and per-rule count table to stderr after the "
            "report, for any --format. Skipped when the same table is already on "
            "stdout. If omitted, SIBAUDIT_SUMMARY=1 turns it on."
        ),
    )
    parser.add_argument(
        "--jobs",
        "-j",
        metavar="N",
        default=None,
        help=(
            "Scan files in N worker processes (default 1). 0 uses every CPU. "
            "Output is the same as a serial scan. If omitted, SIBAUDIT_JOBS is read."
        ),
    )
    parser.add_argument(
        "--sort",
        metavar="KEY",
        default=None,
        help=(
            "Order findings by KEY before printing: 'severity' (HIGH first), "
            "'path' (file then line), or 'rule'. Scan order is kept when omitted. "
            "If omitted, SIBAUDIT_SORT is read."
        ),
    )
    parser.add_argument(
        "--group-by",
        metavar="KEY",
        default=None,
        dest="group_by",
        help=(
            "In the default text report, print a heading per KEY before the "
            "findings in that group: 'rule' or 'file'. Other formats ignore this. "
            "If omitted, SIBAUDIT_GROUP_BY is read."
        ),
    )
    parser.add_argument(
        "--max-findings",
        metavar="N",
        default=None,
        dest="max_findings",
        help=(
            "Print at most N findings (CI logs). The exit code, --fail-on, "
            "--summary counts, --html-report and baseline updates still use every "
            "finding. If omitted, SIBAUDIT_MAX_FINDINGS is read."
        ),
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        default=None,
        help=(
            "Skip the counts table that ends the default text report. JSON, SARIF "
            "and the other machine formats are unchanged. If omitted, "
            "SIBAUDIT_QUIET=1 turns it on."
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    ns = parse_args(sys.argv[1:] if argv is None else argv)
    if ns.list_rules:
        print(format_rule_list())
        sys.exit(0)
    if ns.explain is not None:
        rule = get_rule(ns.explain)
        if rule is None:
            print(f"error: unknown rule code {ns.explain!r}; see --list-rules", file=sys.stderr)
            sys.exit(2)
        print(format_explain(rule))
        sys.exit(0)
    try:
        config = load_config(Path(ns.config)) if ns.config else find_and_load_config(Path.cwd())
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        scan_roots = _scan_targets(ns)
    except ChangedError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        jobs = _parse_jobs(ns.jobs if ns.jobs is not None else os.environ.get("SIBAUDIT_JOBS"))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        max_findings = parse_max_findings(
            ns.max_findings
            if ns.max_findings is not None
            else os.environ.get("SIBAUDIT_MAX_FINDINGS")
        )
    except MaxFindingsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    cache_name = ns.cache or os.environ.get("SIBAUDIT_CACHE")
    cache = ScanCache.load(Path(cache_name)) if cache_name and cache_name.strip() else None
    timings: dict[str, float] | None = {} if ns.timings else None
    findings = scan_paths(
        scan_roots,
        include=ns.include,
        exclude=ns.exclude,
        cache=cache,
        timings=timings,
        jobs=jobs,
    )
    if timings is not None:
        print(format_timings(timings), file=sys.stderr)
    if cache is not None:
        try:
            cache.save()
        except OSError as exc:
            # A cache we cannot write should never fail the scan itself.
            print(f"warning: cannot write cache file: {exc}", file=sys.stderr)
        # Only print cache stats when the --cache flag is explicitly set.
        if isinstance(ns.cache, str) and ns.cache.strip():
            try:
                print(cache.format_stats(), file=sys.stderr)
            except Exception:
                # Never let stats printing affect scan outcome.
                pass
    findings = apply_config(findings, config)
    try:
        only = parse_codes(_flag_or_env(ns.only, "SIBAUDIT_ONLY"))
        findings = apply_filters(
            findings,
            min_severity=parse_severity(ns.min_severity or os.environ.get("SIBAUDIT_MIN_SEVERITY")),
            only=only,
            except_codes=parse_codes(_flag_or_env(ns.except_codes, "SIBAUDIT_EXCEPT")),
        )
        min_confidence = parse_confidence(
            ns.min_confidence or os.environ.get("SIBAUDIT_MIN_CONFIDENCE")
        )
        findings, hidden = split_by_confidence(
            findings, min_confidence, asked_for={*only, *config.rules}
        )
        fail_on = parse_fail_on(ns.fail_on or os.environ.get("SIBAUDIT_FAIL_ON"))
    except FilterError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    if hidden and not _quiet_wanted(ns.quiet):
        print(
            f"note: {hidden} finding{'' if hidden == 1 else 's'} below {min_confidence} "
            "confidence hidden; --min-confidence LOW shows everything",
            file=sys.stderr,
        )
    try:
        sort_mode = parse_sort(ns.sort if ns.sort is not None else os.environ.get("SIBAUDIT_SORT"))
    except SortError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    if sort_mode is not None:
        findings = sort_findings(findings, sort_mode)
    try:
        group_by = parse_group_by(
            ns.group_by if ns.group_by is not None else os.environ.get("SIBAUDIT_GROUP_BY")
        )
    except GroupByError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    root = Path.cwd().resolve()
    if ns.update_baseline and ns.write_baseline:
        print("error: use --update-baseline or --write-baseline, not both", file=sys.stderr)
        sys.exit(2)
    if (
        ns.update_baseline
        and ns.baseline
        and Path(ns.update_baseline).resolve() != Path(ns.baseline).resolve()
    ):
        print(
            "error: --baseline and --update-baseline must name the same file",
            file=sys.stderr,
        )
        sys.exit(2)
    entries = []
    baseline_path = Path(ns.update_baseline) if ns.update_baseline else (
        Path(ns.baseline) if ns.baseline else None
    )
    if baseline_path is not None:
        try:
            entries = load_baseline(baseline_path)
        except BaselineError as exc:
            hint = ""
            if ns.update_baseline and "not found" in str(exc):
                hint = "; use --write-baseline to create the first snapshot"
            print(f"error: {exc}{hint}", file=sys.stderr)
            sys.exit(2)
    if ns.write_baseline:
        write_baseline(Path(ns.write_baseline), findings, root)
    if ns.update_baseline:
        update = rematch_baseline(findings, entries, root)
        write_baseline(Path(ns.update_baseline), update.recorded, root)
        print(format_update_summary(update), file=sys.stderr)
        entries = load_baseline(Path(ns.update_baseline))
    if entries:
        findings = apply_baseline(findings, entries, root)
    if (ns.llm_model or ns.llm_url) and ns.suggest_backend != "local-llm":
        print(
            "error: --llm-model and --llm-url require --suggest-backend local-llm",
            file=sys.stderr,
        )
        sys.exit(2)
    catalog = builtin_catalog()
    if ns.suggest_catalog:
        try:
            catalog = with_overrides(catalog, load_catalog(Path(ns.suggest_catalog)))
        except SuggestError as exc:
            print(f"error: {exc}", file=sys.stderr)
            sys.exit(2)
    model: LocalModelSuggester | None = None
    if ns.suggest_backend == "local-llm":
        try:
            model = LocalModelSuggester(ns.llm_model or "", ns.llm_url or DEFAULT_LOCAL_URL)
        except SuggestError as exc:
            print(f"error: {exc}", file=sys.stderr)
            sys.exit(2)
    if ns.suggest or ns.suggest_catalog or ns.suggest_cmd or model is not None:
        findings = attach_hints(
            findings, catalog=catalog, command=ns.suggest_cmd, model=model
        )
        if model is not None and model.failures:
            print(
                "note: local model gave no answer for "
                f"{model.failures} finding(s); used catalog hints",
                file=sys.stderr,
            )
    output = ns.output or os.environ.get("SIBAUDIT_OUTPUT")
    output_path = Path(output) if output and str(output).strip() else None
    preserve_order = sort_mode is not None
    listed = findings
    if ns.format != "summary":
        listed = cap_findings(findings, max_findings)
        if max_findings is not None and len(findings) > max_findings:
            print(format_cap_note(max_findings, len(findings)), file=sys.stderr)
    quiet = _quiet_wanted(ns.quiet)
    _print_findings(
        listed,
        ns.format,
        output_path,
        preserve_order=preserve_order,
        group_by=group_by,
        summary_findings=findings,
        quiet=quiet,
    )
    if _summary_wanted(ns.summary) and not _summary_on_stdout(
        findings, ns.format, output_path, quiet=quiet
    ):
        print(format_summary(findings), file=sys.stderr)
    if ns.html_report:
        try:
            Path(ns.html_report).write_text(
                format_html(findings, root, preserve_order=preserve_order),
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"error: cannot write HTML report: {exc}", file=sys.stderr)
            sys.exit(2)
    sys.exit(1 if should_fail(findings, fail_on) else 0)


def _parse_jobs(raw: str | None) -> int:
    """Worker count from --jobs / SIBAUDIT_JOBS; blank means 1, 0 means every CPU."""
    if raw is None or not raw.strip():
        return 1
    try:
        value = int(raw.strip())
    except ValueError:
        raise ValueError(f"--jobs needs a whole number, got {raw!r}") from None
    if value < 0:
        raise ValueError(f"--jobs cannot be negative, got {value}")
    if value == 0:
        return os.cpu_count() or 1
    return value


def _summary_wanted(flag: bool | None) -> bool:
    """--summary wins; otherwise SIBAUDIT_SUMMARY set to 1/true/yes turns it on."""
    if flag:
        return True
    return os.environ.get("SIBAUDIT_SUMMARY", "").strip().lower() in {"1", "true", "yes"}


def _quiet_wanted(flag: bool | None) -> bool:
    """--quiet wins; otherwise SIBAUDIT_QUIET set to 1/true/yes turns it on."""
    if flag:
        return True
    return os.environ.get("SIBAUDIT_QUIET", "").strip().lower() in {"1", "true", "yes"}


def _summary_on_stdout(
    findings: list[Finding],
    fmt: str,
    output_path: Path | None,
    *,
    quiet: bool = False,
) -> bool:
    """True when the report already printed the count table to the terminal."""
    if output_path is not None:
        return False
    if fmt == "summary":
        return True
    if quiet:
        return False
    return fmt == "text" and bool(findings)


def _scan_targets(ns: argparse.Namespace) -> list[str]:
    """Paths to scan, optionally narrowed to files git reports as changed."""
    ref = ns.changed_since or os.environ.get("SIBAUDIT_CHANGED_SINCE")
    if ref is None or not str(ref).strip():
        return list(ns.paths)
    changed = list_changed_solidity(str(ref), Path.cwd())
    roots = [Path(p) for p in ns.paths]
    return [str(path) for path in filter_to_roots(changed, roots)]


def _flag_or_env(flag_values: list[str], env_name: str) -> list[str]:
    """CLI flags win; otherwise a comma-separated environment value is used."""
    if flag_values:
        return flag_values
    value = os.environ.get(env_name, "").strip()
    return [value] if value else []


def _print_findings(
    findings: list[Finding],
    fmt: str,
    output_path: Path | None = None,
    *,
    preserve_order: bool = False,
    group_by: str | None = None,
    summary_findings: list[Finding] | None = None,
    quiet: bool = False,
) -> None:
    if output_path is None:
        _write_findings(
            findings,
            fmt,
            sys.stdout,
            preserve_order=preserve_order,
            group_by=group_by,
            summary_findings=summary_findings,
            quiet=quiet,
        )
        return
    buf = io.StringIO()
    _write_findings(
        findings,
        fmt,
        buf,
        preserve_order=preserve_order,
        group_by=group_by,
        summary_findings=summary_findings,
        quiet=quiet,
    )
    try:
        output_path.write_text(buf.getvalue(), encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot write output file: {exc}", file=sys.stderr)
        sys.exit(2)


def _write_findings(
    findings: list[Finding],
    fmt: str,
    out: io.TextIOBase,
    *,
    preserve_order: bool = False,
    group_by: str | None = None,
    summary_findings: list[Finding] | None = None,
    quiet: bool = False,
) -> None:
    if fmt == "json":
        import json

        for f in findings:
            record = {
                "file_path": str(Path(f.file_path)),
                "line_number": f.line_number,
                "code": f.code,
                "severity": f.severity,
                "confidence": confidence_of(f.code),
                "message": f.message,
            }
            if f.suggestion:
                record["suggestion"] = f.suggestion
                if f.suggestion_source:
                    record["suggestion_source"] = f.suggestion_source
            print(json.dumps(record, ensure_ascii=False), file=out)
        return
    if fmt == "github":
        text = format_github_annotations(findings)
        if text:
            print(text, file=out)
        return
    if fmt == "sarif":
        out.write(format_sarif(findings, preserve_order=preserve_order))
        return
    if fmt == "markdown":
        out.write(format_markdown(findings, preserve_order=preserve_order))
        return
    if fmt == "junit":
        out.write(format_junit(findings, preserve_order=preserve_order))
        return
    if fmt == "gitlab":
        out.write(format_gitlab(findings, preserve_order=preserve_order))
        return
    if fmt == "sonarqube":
        out.write(format_sonarqube(findings, preserve_order=preserve_order))
        return
    if fmt == "csv":
        out.write(format_csv(findings, preserve_order=preserve_order))
        return
    if fmt == "ndjson":
        out.write(format_ndjson(findings, preserve_order=preserve_order))
        return
    if fmt == "checkstyle":
        out.write(format_checkstyle(findings, preserve_order=preserve_order))
        return
    counted = summary_findings if summary_findings is not None else findings
    if fmt == "summary":
        print(format_summary(counted), file=out)
        return
    if group_by and findings:
        print(format_grouped_text(findings, group_by), file=out)
    else:
        for f in findings:
            rel = str(Path(f.file_path))
            print(f"{rel}:{f.line_number}: {f.code} {f.message}", file=out)
            if f.suggestion:
                print(f"    hint: {f.suggestion}", file=out)
    if findings and not quiet:
        print(file=out)
        print(format_summary(counted), file=out)

