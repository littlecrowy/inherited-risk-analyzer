"""Unit tests for order-independent CycloneDX parsing and inherited risk analysis."""

from __future__ import annotations

import copy

from inherited_risk.analyzer import analyze_sbom, render_markdown_report
from inherited_risk.risk_clients import ScorecardResult
from inherited_risk.sbom_parser import extract_github_repo, parse_cyclonedx_sbom


def _sample_chain_sbom() -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "component": {"bom-ref": "app", "name": "app", "version": "1.0.0"}
        },
        "components": [
            {
                "bom-ref": "a",
                "name": "pkg-a",
                "version": "1.0.0",
                "purl": "pkg:pypi/pkg-a@1.0.0",
                "externalReferences": [
                    {"type": "vcs", "url": "https://github.com/org/pkg-a.git"}
                ],
            },
            {
                "bom-ref": "b",
                "name": "pkg-b",
                "version": "2.0.0",
                "purl": "pkg:pypi/pkg-b@2.0.0",
                "externalReferences": [
                    {"type": "vcs", "url": "https://github.com/org/pkg-b"}
                ],
            },
            {
                "bom-ref": "c",
                "name": "pkg-c",
                "version": "3.0.0",
                "purl": "pkg:pypi/pkg-c@3.0.0",
                "externalReferences": [
                    {"type": "vcs", "url": "https://github.com/org/pkg-c"}
                ],
            },
        ],
        "dependencies": [
            {"ref": "app", "dependsOn": ["a"]},
            {"ref": "a", "dependsOn": ["b"]},
            {"ref": "b", "dependsOn": ["c"]},
            {"ref": "c", "dependsOn": []},
        ],
    }


def test_cyclonedx_parsing_is_order_independent() -> None:
    root_first = _sample_chain_sbom()
    root_last = copy.deepcopy(root_first)
    root_last["dependencies"].reverse()

    nodes_first = parse_cyclonedx_sbom(root_first)
    nodes_last = parse_cyclonedx_sbom(root_last)

    assert nodes_first == nodes_last

    by_ref = {n.bom_ref: n for n in nodes_first}
    assert by_ref["app"].relationship == "ROOT"
    assert by_ref["a"].relationship == "DIRECT"
    assert by_ref["a"].min_depth == 1
    assert by_ref["b"].relationship == "TRANSITIVE"
    assert by_ref["b"].min_depth == 2
    assert by_ref["c"].relationship == "TRANSITIVE"
    assert by_ref["c"].min_depth == 3


def test_cyclonedx_handles_cycles_without_infinite_loop() -> None:
    sbom = _sample_chain_sbom()
    sbom["dependencies"].append({"ref": "c", "dependsOn": ["a"]})

    nodes = parse_cyclonedx_sbom(sbom)
    by_ref = {n.bom_ref: n for n in nodes}
    assert by_ref["a"].relationship == "DIRECT"
    assert by_ref["c"].relationship == "TRANSITIVE"


def test_extract_github_repo_normalizes_git_suffix() -> None:
    comp = {
        "externalReferences": [
            {"type": "vcs", "url": "https://github.com/ossf/scorecard.git"}
        ]
    }
    assert extract_github_repo(comp) == "ossf/scorecard"


def test_analyze_sbom_computes_inherited_risk_gap_and_renders_markdown() -> None:
    sbom = _sample_chain_sbom()

    fake_scores = {
        "org/pkg-a": ScorecardResult("org/pkg-a", 8.5, "2026-12-01", {"Maintained": 10}),
        "org/pkg-b": ScorecardResult("org/pkg-b", 6.0, "2026-12-01", {"Code-Review": 4}),
        "org/pkg-c": ScorecardResult("org/pkg-c", 3.5, "2026-12-01", {"Maintained": 0}),
    }
    fake_vulns = {
        "pkg:pypi/pkg-a@1.0.0": [],
        "pkg:pypi/pkg-b@2.0.0": ["GHSA-1111-2222-3333"],
        "pkg:pypi/pkg-c@3.0.0": ["CVE-2025-0001", "CVE-2025-0002"],
    }

    report = analyze_sbom(
        sbom,
        scorecard_fetcher=lambda repo: fake_scores[repo],
        osv_fetcher=lambda purls: {p: fake_vulns.get(p, []) for p in purls},
    )

    assert report["summary"]["direct"]["mean_scorecard"] == 8.5
    assert report["summary"]["transitive"]["min_scorecard"] == 3.5
    assert report["summary"]["transitive"]["total_osv_vulns"] == 3
    assert report["summary"]["inherited_risk_gap_mean_to_min"] == 5.0

    md = render_markdown_report(report)
    assert "# Inherited Supply Chain Risk Report: `app`" in md
    assert "Inherited Risk Gap (Direct Mean - Transitive Min)" in md
    assert "`5.0`" in md
    assert report["summary"]["top_weak_transitive_checks"] == {
        "Code-Review": 1,
        "Maintained": 1,
    }


def test_registry_resolver_url_and_purl_normalization() -> None:
    from inherited_risk.registry_resolver import (
        normalize_github_url,
        parse_purl,
        resolve_github_from_purl,
    )

    assert normalize_github_url("git+https://github.com/expressjs/express.git") == "expressjs/express"
    assert normalize_github_url("git@github.com:axios/axios.git") == "axios/axios"
    assert normalize_github_url("github:debug-js/debug") == "debug-js/debug"
    assert normalize_github_url("https://github.com/sponsors/someone") is None

    assert parse_purl("pkg:pypi/flask@3.0.3") == ("pypi", "flask")
    assert parse_purl("pkg:npm/%40types/node@20.1.0") == ("npm", "@types/node")
    assert resolve_github_from_purl("pkg:golang/github.com/gin-gonic/gin@v1.10.0") == "gin-gonic/gin"


def test_analyze_sbom_uses_purl_resolver_when_external_refs_missing() -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "app", "name": "app"}},
        "components": [
            {"bom-ref": "x", "name": "express", "version": "4.19.2", "purl": "pkg:npm/express@4.19.2"}
        ],
        "dependencies": [{"ref": "app", "dependsOn": ["x"]}],
    }

    report = analyze_sbom(
        sbom,
        scorecard_fetcher=lambda repo: ScorecardResult(repo, 7.5, "2026-12-01", {}),
        osv_fetcher=lambda purls: {p: [] for p in purls},
        repo_resolver=lambda purl: "expressjs/express",
    )
    assert report["components"][0]["github_repo"] == "expressjs/express"
    assert report["components"][0]["scorecard_score"] == 7.5


def test_syft_unrooted_sbom_infers_direct_roots_and_skips_files() -> None:
    syft_like = {
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"bom-ref": "dir-hash-123", "type": "file", "name": "."}},
        "components": [
            {"bom-ref": "lockfile-1", "type": "file", "name": "uv.lock"},
            {"bom-ref": "pkg-a", "type": "library", "name": "alpha", "version": "1.0"},
            {"bom-ref": "pkg-b", "type": "library", "name": "beta", "version": "2.0"},
        ],
        "dependencies": [{"ref": "pkg-a", "dependsOn": ["pkg-b"]}],
    }
    nodes = parse_cyclonedx_sbom(syft_like)
    by_ref = {n.bom_ref: n for n in nodes}
    assert "lockfile-1" not in by_ref
    assert by_ref["pkg-a"].relationship == "DIRECT"
    assert by_ref["pkg-b"].relationship == "TRANSITIVE"


def test_parse_gomod_direct_modules() -> None:
    from inherited_risk.sbom_parser import parse_gomod_direct_modules

    sample = """
    module github.com/ossf/scorecard
    require (
        github.com/google/go-github/v53 v53.2.0
        golang.org/x/sys v0.20.0 // indirect
    )
    require github.com/spf13/cobra v1.8.0
    """
    direct = parse_gomod_direct_modules(sample)
    assert direct == {"github.com/google/go-github/v53", "github.com/spf13/cobra"}


def test_parse_go_import_meta_handles_both_attribute_orders() -> None:
    from inherited_risk.registry_resolver import parse_go_import_meta

    html_name_first = '<meta name="go-import" content="cloud.google.com/go git https://github.com/googleapis/google-cloud-go">'
    html_content_first = '<meta content="cel.dev/expr git https://github.com/google/cel-spec" name="go-import">'
    assert parse_go_import_meta(html_name_first) == "googleapis/google-cloud-go"
    assert parse_go_import_meta(html_content_first) == "google/cel-spec"


def test_fetch_osv_batch_marks_error_on_timeout(monkeypatch) -> None:
    import inherited_risk.risk_clients as rc

    def _fail_urlopen(*args, **kwargs):
        raise TimeoutError("simulated timeout")

    monkeypatch.setattr(rc, "urlopen", _fail_urlopen)
    res = rc.fetch_osv_batch(["pkg:pypi/flask@3.0.3"], retries=0)
    assert res["pkg:pypi/flask@3.0.3"].status == "ERROR"
    assert res["pkg:pypi/flask@3.0.3"].vuln_ids == []
    assert "simulated timeout" in (res["pkg:pypi/flask@3.0.3"].error or "")


def test_analyze_sbom_separates_osv_errors_from_zero_vulns() -> None:
    from inherited_risk.risk_clients import OsvQueryResult

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "app", "name": "app"}},
        "components": [
            {"bom-ref": "x", "name": "flask", "version": "3.0.3", "purl": "pkg:pypi/flask@3.0.3"}
        ],
        "dependencies": [{"ref": "app", "dependsOn": ["x"]}],
    }

    report = analyze_sbom(
        sbom,
        scorecard_fetcher=lambda repo: ScorecardResult(repo, 7.1, "2026-12-01", {}),
        osv_fetcher=lambda purls: {
            p: OsvQueryResult(purl=p, status="ERROR", vuln_ids=[], error="timeout")
            for p in purls
        },
        repo_resolver=lambda purl: "pallets/flask",
    )
    assert report["summary"]["direct"]["osv_checked_count"] == 0
    assert report["summary"]["direct"]["osv_error_count"] == 1
    assert report["components"][0]["osv_status"] == "ERROR"
    md = render_markdown_report(report)
    assert "ERROR (timeout)" in md


def test_classification_source_provenance_and_gomod_unknown_depth() -> None:
    rooted = _sample_chain_sbom()
    rooted_nodes = {n.bom_ref: n for n in parse_cyclonedx_sbom(rooted)}
    assert rooted_nodes["a"].classification_source == "cyclonedx_root_bfs"
    assert rooted_nodes["b"].min_depth == 2

    flat_go = {
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"bom-ref": "dir-1", "name": "repo"}},
        "components": [
            {"bom-ref": "m1", "type": "library", "name": "github.com/org/direct"},
            {"bom-ref": "m2", "type": "library", "name": "github.com/org/indirect"},
        ],
        "dependencies": [],
    }
    go_nodes = {
        n.name: n
        for n in parse_cyclonedx_sbom(flat_go, direct_names={"github.com/org/direct"})
    }
    assert go_nodes["github.com/org/direct"].relationship == "DIRECT"
    assert go_nodes["github.com/org/direct"].min_depth == 1
    assert go_nodes["github.com/org/direct"].classification_source == "gomod_manifest_inference"
    assert go_nodes["github.com/org/indirect"].relationship == "TRANSITIVE"
    assert go_nodes["github.com/org/indirect"].min_depth is None
    assert go_nodes["github.com/org/indirect"].classification_source == "gomod_manifest_inference"


def test_sensitivity_bounds_distinguish_robust_vs_sensitive_drops() -> None:
    from inherited_risk.analyzer import EvaluatedComponent, compute_sensitivity_bounds

    # Robust case (like axios): 1/1 direct scored 7.4, 2/3 transitive scored 4.0 -> upper bound (8+10)/3 = 6.0 < 7.4
    d_robust = compute_sensitivity_bounds(
        [EvaluatedComponent("d1", "1.0", "DIRECT", 1, None, None, 7.4, None, {}, [])]
    )
    t_robust = compute_sensitivity_bounds([
        EvaluatedComponent("t1", "1.0", "TRANSITIVE", 2, None, None, 4.0, None, {}, []),
        EvaluatedComponent("t2", "1.0", "TRANSITIVE", 2, None, None, 4.0, None, {}, []),
        EvaluatedComponent("t3", "1.0", "TRANSITIVE", 2, None, None, None, None, {}, []),
    ])
    assert d_robust["lower_bound_mean"] == 7.4
    assert t_robust["upper_bound_mean"] == 6.0
    assert d_robust["lower_bound_mean"] > t_robust["upper_bound_mean"]

    # Sensitive case (like darnit): 1/4 direct scored 7.0 -> lower bound 1.75 < transitive upper bound
    d_sens = compute_sensitivity_bounds([
        EvaluatedComponent("d1", "1.0", "DIRECT", 1, None, None, 7.0, None, {}, []),
        EvaluatedComponent("d2", "1.0", "DIRECT", 1, None, None, None, None, {}, []),
        EvaluatedComponent("d3", "1.0", "DIRECT", 1, None, None, None, None, {}, []),
        EvaluatedComponent("d4", "1.0", "DIRECT", 1, None, None, None, None, {}, []),
    ])
    assert d_sens["lower_bound_mean"] == 1.75
    assert d_sens["upper_bound_mean"] == 9.25


def test_explicit_root_component_on_axios_sbom_is_order_independent() -> None:
    import json
    from pathlib import Path

    sbom_path = Path(__file__).resolve().parent.parent / "examples" / "real_sboms" / "axios_syft.cdx.json"
    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    reversed_sbom = json.loads(json.dumps(sbom))
    reversed_sbom["dependencies"] = list(reversed(reversed_sbom["dependencies"]))

    nodes = parse_cyclonedx_sbom(sbom, root_component_name="axios")
    rev_nodes = parse_cyclonedx_sbom(reversed_sbom, root_component_name="axios")

    assert [(n.name, n.relationship, n.min_depth) for n in nodes] == [
        (n.name, n.relationship, n.min_depth) for n in rev_nodes
    ]
    roots = [n for n in nodes if n.relationship == "ROOT"]
    directs = sorted(n.name for n in nodes if n.relationship == "DIRECT")
    trans = [n for n in nodes if n.relationship == "TRANSITIVE"]

    assert len(roots) == 1 and roots[0].name == "axios" and roots[0].min_depth == 0
    assert roots[0].classification_source == "explicit_root_bfs"
    assert directs == ["follow-redirects", "form-data", "https-proxy-agent"]
    assert len(trans) == 22


def test_axios_root_reclassification_flips_direct_vs_transitive_robustness() -> None:
    from pathlib import Path
    from examples.replay_snapshot import replay_axios_root_corrected

    root = Path(__file__).resolve().parent.parent
    res = replay_axios_root_corrected(
        root / "examples" / "real_sboms" / "axios_syft.cdx.json",
        root / "examples" / "axios_components_snapshot.json",
    )
    assert res["root_score"] == 7.4
    assert res["direct_count"] == 3 and res["direct_scored"] == 3
    assert res["direct_mean"] == 4.6
    assert res["trans_count"] == 22 and res["trans_scored"] == 13
    assert res["trans_mean"] == 3.89
    assert res["trans_bounds"] == (2.30, 6.39)
    assert res["direct_vs_trans_robust"] is False
    assert res["root_vs_trans_robust"] is True
    assert res["weak_trans_confirmed"] == 9
    assert res["weak_trans_scored_pct"] == 69.2
    assert res["weak_trans_total_lo"] == 40.9
    assert res["weak_trans_total_hi"] == 81.8


def test_cli_supports_root_name_flag(tmp_path, monkeypatch) -> None:
    import json
    import inherited_risk.analyzer as analyzer_mod
    from inherited_risk.cli import main as cli_main
    from inherited_risk.risk_clients import OsvQueryResult

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "dir-root", "name": "dir-root"}},
        "components": [
            {"bom-ref": "app-ref", "type": "library", "name": "my-app", "purl": "pkg:npm/my-app@1.0.0"},
            {"bom-ref": "d1", "type": "library", "name": "direct-pkg", "purl": "pkg:npm/direct-pkg@1.0.0"},
            {"bom-ref": "t1", "type": "library", "name": "trans-pkg", "purl": "pkg:npm/trans-pkg@1.0.0"},
        ],
        "dependencies": [
            {"ref": "app-ref", "dependsOn": ["d1"]},
            {"ref": "d1", "dependsOn": ["t1"]},
        ],
    }
    sbom_file = tmp_path / "sbom.json"
    json_out = tmp_path / "report.json"
    md_out = tmp_path / "report.md"
    sbom_file.write_text(json.dumps(sbom), encoding="utf-8")

    monkeypatch.setattr(analyzer_mod, "resolve_github_from_purl", lambda p: f"org/{p.split('/')[-1].split('@')[0]}")
    scores = {"org/my-app": 8.0, "org/direct-pkg": 5.0, "org/trans-pkg": 3.0}
    monkeypatch.setattr(
        analyzer_mod,
        "fetch_scorecard",
        lambda repo: ScorecardResult(repo, scores.get(repo), "2026-12-09", {}),
    )
    monkeypatch.setattr(
        analyzer_mod,
        "fetch_osv_batch",
        lambda purls: {p: OsvQueryResult(p, "OK", []) for p in purls},
    )
    # Also update default arguments bound in analyze_sbom via a thin wrapper in analyzer_mod? Wait: cli imports analyze_sbom directly.
    # Since analyze_sbom binds defaults at definition time, override via __defaults__ restoration in monkeypatch or call cli with default kwargs?
    monkeypatch.setattr(
        "inherited_risk.cli.analyze_sbom",
        lambda data, **kw: analyzer_mod.analyze_sbom(
            data,
            scorecard_fetcher=lambda repo: ScorecardResult(repo, scores.get(repo), "2026-12-09", {}),
            osv_fetcher=lambda purls: {p: OsvQueryResult(p, "OK", []) for p in purls},
            repo_resolver=lambda p: f"org/{p.split('/')[-1].split('@')[0]}",
            **kw,
        ),
    )

    rc = cli_main([str(sbom_file), "--root-name", "my-app", "--json-out", str(json_out), "--md-out", str(md_out)])
    assert rc == 0
    saved = json.loads(json_out.read_text(encoding="utf-8"))
    assert saved["application"] == "my-app"
    assert saved["summary"]["root"]["scorecard_score"] == 8.0
    assert saved["summary"]["direct"]["component_count"] == 1
    assert saved["summary"]["transitive"]["component_count"] == 1
    assert saved["summary"]["sensitivity"]["root_vs_transitive_robust"] is True
    assert "Root Project (`depth = 0`):" in md_out.read_text(encoding="utf-8")


def test_explicit_root_raises_on_ambiguous_multi_version_name() -> None:
    import pytest

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "dir", "name": "dir"}},
        "components": [
            {"bom-ref": "pkg@1.0.0", "type": "library", "name": "pkg", "purl": "pkg:npm/pkg@1.0.0"},
            {"bom-ref": "pkg@2.0.0", "type": "library", "name": "pkg", "purl": "pkg:npm/pkg@2.0.0"},
        ],
        "dependencies": [{"ref": "pkg@2.0.0", "dependsOn": ["pkg@1.0.0"]}],
    }
    with pytest.raises(ValueError, match="Ambiguous root_component_name 'pkg'"):
        parse_cyclonedx_sbom(sbom, root_component_name="pkg")

    nodes = parse_cyclonedx_sbom(sbom, root_purl="pkg:npm/pkg@2.0.0")
    by_ref = {n.bom_ref: n for n in nodes}
    assert by_ref["pkg@2.0.0"].relationship == "ROOT"
    assert by_ref["pkg@1.0.0"].relationship == "DIRECT"


def test_explicit_root_raises_on_missing_root_selector() -> None:
    import pytest

    sbom = _sample_chain_sbom()
    with pytest.raises(ValueError, match="not found in SBOM components"):
        parse_cyclonedx_sbom(sbom, root_component_name="does-not-exist")
    with pytest.raises(ValueError, match="not found in SBOM components"):
        parse_cyclonedx_sbom(sbom, root_bom_ref="missing-ref")
