"""A2 mutation run: bypass each decisive verifier guard and prove the suite kills it.

Numbering is the A2 M1xx series; the frozen M47-M62 table is unchanged. Each
mutant is one exact textual replacement applied to a throwaway copy of the
repository; the tests/ suite (T01-T17 included) must fail, and the named killer
test must be among the observed failures. A surviving mutant or an unmatched
killer fails the run.
"""
import argparse
import datetime as dt
import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# runs/zh_retro is a committed archive the suite reproduces; only transient
# run outputs are excluded from the throwaway copy.
COPY_EXCLUDE = {'.git', 'frozen_reference', 'dist', 'evidence', '__pycache__'}
COPY_IGNORE = {'a2_mutation', 'original_smoke', 'local_e2_design_smoke.json',
               'frozen_reference_full', 'frozen_reference_recheck'}

MUTANTS = [
    {'id': 'M101', 'guard': 'pinned-input digest comparison is skipped',
     'old': "if sha(case.get(name)) != entries[name]:",
     'new': "if False and sha(case.get(name)) != entries[name]:",
     'killer': 'test_post_seal_gate_change_is_detected'},
    {'id': 'M102', 'guard': 'requirement creator binding is not checked',
     'old': "elif req.get('created_by_finding_id') != fid:",
     'new': "elif False:",
     'killer': 'test_wrong_creator_is_invalid'},
    {'id': 'M103', 'guard': 'link revision mismatch is accepted',
     'old': "            elif not positive_int(link.get('requirement_revision')) \\\n"
            "                    or link.get('requirement_revision') != req.get('revision'):",
     'new': "            elif False:",
     'killer': 'test_link_stale_revision'},
    {'id': 'M104', 'guard': 'target-equals-source detection is skipped',
     'old': "if state == 'SAME':",
     'new': "if False and state == 'SAME':",
     'killer': 'test_c02_target_equals_source'},
    {'id': 'M105', 'guard': 'parallel/branch relations are accepted as legal',
     'old': "return 'UNSUPPORTED', 'parallel releases or branch merges are not defined in this profile'",
     'new': "return 'OK', 'parallel releases or branch merges are not defined in this profile'",
     'killer': 'test_unsupported_relation'},
    {'id': 'M106', 'guard': 'verification-before-finding order is not checked',
     'old': "elif when(target['verified_at']) < when(f['observed_at']):",
     'new': "elif False:",
     'killer': 'test_verification_precedes_finding'},
    {'id': 'M107', 'guard': 'skipped tests are tolerated in coverage',
     'old': "if skips > 0:",
     'new': "if False:",
     'killer': 'test_skipped_tests_break_coverage'},
    {'id': 'M108', 'guard': 'typed test-run stdout is not verified',
     'old': "                if not isinstance(t_stdout, str) or sha_text(t_stdout) != test.get('stdout_sha256'):",
     'new': "                if False:",
     'killer': 'test_typed_test_stdout_is_verified'},
    {'id': 'M109', 'guard': 'executed test id count is not compared to tests_run',
     'old': "if not ids_ok or len(test_ids) != tests_run:",
     'new': "if not ids_ok:",
     'killer': 'test_test_id_list_must_match_tests_run'},
    {'id': 'M110', 'guard': 'empty findings accepted without observation attestation',
     'old': "if scope.get('finding_observation_complete') is not True:",
     'new': "if False:",
     'killer': 'test_empty_findings_requires_complete_observation'},
    {'id': 'M111', 'guard': 'unattributed finding is silently excluded',
     'old': "if src is None:\n            return 'none', ('NFI', 'A2_UNRESOLVED_SOURCE_ATTRIBUTION',",
     'new': "if src is None:\n            return 'excluded', (None, 'A2_UNRESOLVED_SOURCE_ATTRIBUTION',",
     'killer': 'test_unknown_attribution_is_nfi'},
    {'id': 'M112', 'guard': 'stored historical mismatch is not reported',
     'old': "if not match:",
     'new': "if False:",
     'killer': 'test_stored_false_recompute_true_mismatch'},
    {'id': 'M113', 'guard': 'self-declared attribution basis is accepted',
     'old': "or not basis or basis == 'SELF_DECLARED'",
     'new': "or not basis",
     'killer': 'test_self_declared_exclusion_is_rejected'},
    {'id': 'M114', 'guard': 'duplicate raw signal identities are tolerated',
     'old': "if len(set(ids)) != len(ids) or not all(isinstance(x,str) and x for x in ids):",
     'new': "if not all(isinstance(x,str) and x for x in ids):",
     'killer': 'test_duplicate_raw_signal_identity'},
    {'id': 'M115', 'guard': 'incomplete obligations before due are not PENDING',
     'old': "                        if ob['status'] == 'OPEN' and audit < due_at:",
     'new': "                        if False:",
     'killer': 'test_not_yet_due_is_pending'},
    {'id': 'M116', 'guard': 'target gate evaluated after cutoff is accepted',
     'old': "                if gtime > tcutoff:",
     'new': "                if False and gtime > tcutoff:",
     'killer': 'test_target_gate_after_target_cutoff'},
    {'id': 'M117', 'guard': 'declared-vs-recomputed mismatch only in one direction',
     'old': "mismatched = [k for k in TARGET_BOOLEANS if declared[k] != recomputed[k]]",
     'new': "mismatched = [k for k in TARGET_BOOLEANS if declared[k] and not recomputed[k]]",
     'killer': 'test_declared_false_against_green_evidence_is_mismatch'},
    {'id': 'M119', 'guard': 'duplicate finding identity conflict is skipped',
     'old': "        if conflicted_findings:",
     'new': "        if False:",
     'killer': 'test_duplicate_finding_identity_is_not_dropped'},
    {'id': 'M120', 'guard': 'attribution evidence digest is not verified',
     'old': "            if evidence.get('sha256') != sha(payload):",
     'new': "            if False:",
     'killer': 'test_fabricated_attribution_evidence_is_rejected'},
    {'id': 'M121', 'guard': 'target population attestation is skipped',
     'old': "        if (not isinstance(attestation, dict)\n"
            "                or attestation.get('complete') is not True",
     'new': "        if False and (not isinstance(attestation, dict)\n"
            "                or attestation.get('complete') is not True",
     'killer': 'test_population_attestation_is_required'},
    {'id': 'M118', 'guard': 'change requirement revision is not compared',
     'old': "            if (change.get('requirement_id') != req.get('requirement_id')\n"
            "                    or change.get('requirement_revision') != req.get('revision')):",
     'new': "            if (False and (change.get('requirement_id') != req.get('requirement_id')\n"
            "                    or change.get('requirement_revision') != req.get('revision'))):",
     'killer': 'test_revision_mismatch'},
    {'id': 'M122', 'guard': 'frozen snapshot cutoff is not compared to the source cutoff',
     'old': "                if when(frozen['cutoff']) != cutoff:",
     'new': "                if False:",
     'killer': 'test_snapshot_payload_cutoff_must_match_the_source_cutoff'},
    {'id': 'M123', 'guard': 'source waiver approver validity is not checked',
     'old': "            problem = _principal_valid(regs['principals'], pid, at_time)\n"
            "            if problem:",
     'new': "            problem = None\n"
            "            if problem:",
     'killer': 'test_waiver_approver_must_be_valid_at_the_recorded_time'},
    {'id': 'M124', 'guard': 'release decision approver validity is not checked',
     'old': "                problem = _principal_valid(regs['principals'],\n"
            "                                           decision.get('approved_by'), approved_time)\n"
            "                if problem:",
     'new': "                problem = None\n"
            "                if problem:",
     'killer': 'test_unknown_release_decision_approver_is_rejected'},
    {'id': 'M125', 'guard': 'population disposition time after cutoff is accepted',
     'old': "                if when(row.get('decision_time')) > tcutoff:",
     'new': "                if False and when(row.get('decision_time')) > tcutoff:",
     'killer': 'test_population_disposition_after_target_cutoff_is_rejected'},
    {'id': 'M126', 'guard': 'changes differing from the build commit skip inclusion checks',
     'old': "                    if change_commit == src_commit:\n                        continue",
     'new': "                    if True:\n                        continue",
     'killer': 'test_multi_change_without_inclusion_evidence_is_nfi'},
    {'id': 'M150', 'guard': 'selected path approval-before-release order is not checked',
     'old': "                       and approved <= released and released <= tcutoff)",
     'new': "                       and released <= tcutoff)",
     'killer': 'test_selected_path_after_target_cutoff_is_rejected'},
    {'id': 'M151', 'guard': 'unparseable stdout is not classified as NFI',
     'old': "            except ValueError as exc:\n"
            "                problems.append(('NFI', 'A2_TARGET_ORIGINAL_UNPARSEABLE', str(exc)))\n"
            "                stdout_ok = False",
     'new': "            except ValueError:\n"
            "                pass",
     'killer': 'test_unparseable_stdout_original_is_nfi'},
    {'id': 'M145', 'guard': 'per-test outcomes are not cross-checked with the summary',
     'old': "    outcomes_consistent = (",
     'new': "    outcomes_consistent = True or (",
     'killer': 'test_line_outcome_contradicts_summary_is_rejected'},
    {'id': 'M146', 'guard': 'anchor evidence digest is not verified',
     'old': "                    anchor_digest_ok = anchor.get('sha256') == sha(ap)",
     'new': "                    anchor_digest_ok = True",
     'killer': 'test_anchor_evidence_digest_must_match'},
    {'id': 'M147', 'guard': 'anchor evidence commits are not bound',
     'old': "                    binds = (ap.get('source_commit') == src_commit\n"
            "                             and ap.get('episode_commit') == commit)",
     'new': "                    binds = True",
     'killer': 'test_anchor_evidence_must_bind_the_commits'},
    {'id': 'M148', 'guard': 'anchor ancestry result is not checked',
     'old': "                    ancestry_ok = ap.get('ancestry_exit_code') == 0",
     'new': "                    ancestry_ok = True",
     'killer': 'test_anchor_evidence_must_prove_ancestry'},
    {'id': 'M149', 'guard': 'anchor application diff is not checked',
     'old': "                    app_ok = (ap.get('app_diff_exit_code') == 0\n"
            "                              and isinstance(ap.get('app_changed_files'), list)\n"
            "                              and ap.get('app_changed_files') == [])",
     'new': "                    app_ok = True",
     'killer': 'test_anchor_evidence_must_show_unchanged_application'},
    {'id': 'M127', 'guard': 'typed registries escape the input binding',
     'old': "        sections = SECTIONS",
     'new': "        sections = SECTIONS[:13]",
     'killer': 'test_typed_registries_join_the_input_binding'},
    {'id': 'M128', 'guard': 'intermediate lineage episodes are not validated',
     'old': "        chain = []\n        cursor = (target_ep.get('parent_episode_ids') or [None])[0]",
     'new': "        return []\n        chain = []\n        cursor = (target_ep.get('parent_episode_ids') or [None])[0]",
     'killer': 'test_intermediate_episode_corruption_blocks'},
    {'id': 'M129', 'guard': 'orphan target dispositions are accepted',
     'old': "        for d in dispositions:\n            if not isinstance(d, dict) or d.get('signal_id') not in inventory_ids:",
     'new': "        for d in dispositions:\n            if False:",
     'killer': 'test_target_population_orphan_disposition_blocks'},
    {'id': 'M130', 'guard': 'policy version conflict is accepted',
     'old': "            for label, row in target_rows:",
     'new': "            for label, row in []:",
     'killer': 'test_policy_version_conflict_blocks'},
    {'id': 'M135', 'guard': 'target exclusion authority is not checked',
     'old': "                if row.get('actor') not in (tpolicy.get('exclusion_authorities') or []):",
     'new': "                if False:",
     'killer': 'test_authorized_exclusion_requires_policy_authority'},
    {'id': 'M136', 'guard': 'target candidate may bind a non-effective disposition',
     'old': "            if cc[0].get('disposition_id') != row.get('disposition_id'):",
     'new': "            if False:",
     'killer': 'test_candidate_must_bind_the_effective_disposition'},
    {'id': 'M137', 'guard': 'target attestation evidence fields are not required',
     'old': "                or not isinstance(attestation.get('query_rule_hash'), str)\n"
            "                or not attestation.get('query_rule_hash')\n"
            "                or not isinstance(attestation.get('collector_version'), str)\n"
            "                or not attestation.get('collector_version')):",
     'new': "                or False):",
     'killer': 'test_target_attestation_requires_evidence_fields'},
    {'id': 'M138', 'guard': 'audit-section drift contaminates source history',
     'old': "                    where_of = lambda n: 'historical' if n in SOURCE_SECTIONS else 'audit'",
     'new': "                    where_of = lambda n: 'historical'",
     'killer': 'test_audit_drift_keeps_source_history'},
    {'id': 'M139', 'guard': 'intermediate history declaration is not compared',
     'old': "                if stored_history['closed'] != recomputed_closed:",
     'new': "                if False:",
     'killer': 'test_intermediate_history_declaration_mismatch_blocks'},
    {'id': 'M140', 'guard': 'intermediate snapshot may be generated after its cutoff',
     'old': "                    if generated > episode_cutoff or generated > audit:",
     'new': "                    if False:",
     'killer': 'test_intermediate_snapshot_after_cutoff_blocks'},
    {'id': 'M141', 'guard': 'duplicate summary lines are tolerated',
     'old': "    if len(ran_hits) != 1 or len(result_hits) != 1:",
     'new': "    if False:",
     'killer': 'test_duplicate_ran_lines_are_rejected'},
    {'id': 'M144', 'guard': 'content after the final summary is tolerated',
     'old': "    if text[result.end():].strip():",
     'new': "    if False:",
     'killer': 'test_trailing_noise_after_summary_is_rejected'},
    {'id': 'M142', 'guard': 'source episode identity is not compared to the scope',
     'old': "        if source_ep.get('service_id') != scope.get('service_id'):",
     'new': "        if False:",
     'killer': 'test_source_episode_identity_must_match_scope'},
    {'id': 'M143', 'guard': 'target snapshot identity is not checked',
     'old': "            drift = [k for k, want in expected_identity.items()\n"
            "                     if payload.get(k) != want]\n"
            "            if drift:",
     'new': "            if False:",
     'killer': 'test_target_snapshot_identity_must_match'},
    {'id': 'M159', 'guard': 'due time gates completed obligations',
     'old': "                        if ob['status'] == 'OPEN' and audit < due_at:",
     'new': "                        if audit < due_at:",
     'killer': 'test_early_completion_before_due_is_completed'},
    {'id': 'M152', 'guard': 'malformed finding entries are tolerated',
     'old': "        if malformed_findings:",
     'new': "        if False:",
     'killer': 'test_findings_entries_must_be_objects'},
    {'id': 'M153', 'guard': 'principal records may omit valid_from',
     'old': "    if not row.get('valid_from'):",
     'new': "    if False:",
     'killer': 'test_principal_requires_valid_from'},
    {'id': 'M154', 'guard': 'signals may be ingested before they are observed',
     'old': "        if ingest < event:",
     'new': "        if False:",
     'killer': 'test_signal_ingest_before_event_blocks'},
    {'id': 'M155', 'guard': 'dispositions may precede the signal ingestion',
     'old': "        if decision < ingest:",
     'new': "        if False:",
     'killer': 'test_disposition_before_signal_blocks'},
    {'id': 'M156', 'guard': 'typed test run command is not compared',
     'old': "            elif not (test.get('command') == cov.get('command')",
     'new': "            elif False and (test.get('command') == cov.get('command')",
     'killer': 'test_typed_command_mismatch_blocks'},
    {'id': 'M157', 'guard': 'intermediate snapshot identity is not checked',
     'old': "                if mismatch:",
     'new': "                if False and mismatch:",
     'killer': 'test_intermediate_snapshot_identity_must_match'},
    {'id': 'M158', 'guard': 'intermediate chain is not walked in lineage order',
     'old': "        chain.reverse()",
     'new': "        pass",
     'killer': 'test_legal_two_intermediate_chain_closes'},
    {'id': 'M132', 'guard': 'intermediate episode service is not compared to the scope',
     'old': "            if ep.get('service_id') != scope.get('service_id'):",
     'new': "            if False:",
     'killer': 'test_intermediate_service_mismatch_blocks'},
    {'id': 'M133', 'guard': 'intermediate gate after its cutoff is accepted',
     'old': "                    if gate_time > episode_cutoff:",
     'new': "                    if False and gate_time > episode_cutoff:",
     'killer': 'test_intermediate_gate_after_cutoff_blocks'},
    {'id': 'M134', 'guard': 'intermediate waiver approver is not validated',
     'old': "                        principal_problem = _principal_valid(\n"
            "                            regs['principals'], waiver.get('approved_by'), approved)",
     'new': "                        principal_problem = None",
     'killer': 'test_intermediate_waiver_requires_valid_approver'},
    {'id': 'M131', 'guard': 'self-attested attribution evidence discharges the obligation',
     'old': "            return 'none', ('NFI', 'A2_ATTRIBUTION_SELF_ATTESTED',\n"
            "                            'inline attribution evidence is authored by the case producer '\n"
            "                            'and cannot discharge the obligation')",
     'new': "            return 'excluded', {'finding_id': fid, 'source_release_id': src}",
     'killer': 'test_self_consistent_attribution_stays_nfi'},
]

FAIL_LINE = re.compile(r'^FAIL: (\w+)', re.MULTILINE)
ERROR_LINE = re.compile(r'^ERROR: (\w+)', re.MULTILINE)
MUTANT_TIMEOUT_SECONDS = 300


def _tree_digest(root: Path) -> str:
    lines = []
    for p in sorted(x for x in root.rglob('*') if x.is_file() and '__pycache__' not in x.parts):
        lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root).as_posix()}")
    return hashlib.sha256(('\n'.join(lines) + '\n').encode('utf-8')).hexdigest()


def _copy_repo(dst: Path):
    def ignore(dir_path, names):
        rel = Path(dir_path)
        skip = {n for n in names if n in COPY_EXCLUDE}
        if rel == ROOT / 'runs':
            skip |= {n for n in names if n in COPY_IGNORE}
        return list(skip)
    shutil.copytree(ROOT, dst, ignore=ignore)


def _run_suite(tree: Path, timeout: int):
    try:
        p = subprocess.run([sys.executable, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v'],
                           cwd=tree, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr, False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode('utf-8', 'replace') if isinstance(exc.stdout, bytes) else (exc.stdout or '')
        err = exc.stderr.decode('utf-8', 'replace') if isinstance(exc.stderr, bytes) else (exc.stderr or '')
        return 124, out, err, True


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', default='runs/a2_mutation')
    args = ap.parse_args()
    out = (ROOT / args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    verifier = ROOT / 'verifier/closure_audit.py'
    src = verifier.read_text(encoding='utf-8')

    invalid = []
    for m in MUTANTS:
        count = src.count(m['old'])
        if count != 1:
            invalid.append({'id': m['id'], 'occurrences': count})
    if invalid:
        raise SystemExit(f"invalid mutants (guard snippet not unique): {invalid}")

    tmp = Path(tempfile.mkdtemp(prefix='a2-mutation-'))
    control = tmp / 'control'
    _copy_repo(control)
    control_start = time.monotonic()
    rc, stdout, stderr, timed_out = _run_suite(control, MUTANT_TIMEOUT_SECONDS)
    control_elapsed = round(time.monotonic() - control_start, 3)
    (out / 'control.stdout.log').write_text(stdout, encoding='utf-8')
    (out / 'control.stderr.log').write_text(stderr, encoding='utf-8')
    if rc != 0 or timed_out:
        raise SystemExit('control run is not green; refusing to score mutants')

    rows = []
    for m in MUTANTS:
        tree = tmp / m['id']
        _copy_repo(tree)
        mutant_src = src.replace(m['old'], m['new'])
        mutant_file = tree / 'verifier/closure_audit.py'
        mutant_file.write_text(mutant_src, encoding='utf-8')
        mutant_sha256 = hashlib.sha256(mutant_file.read_bytes()).hexdigest()
        started_utc = dt.datetime.now(dt.timezone.utc).isoformat()
        start = time.monotonic()
        rc, stdout, stderr, timed_out = _run_suite(tree, MUTANT_TIMEOUT_SECONDS)
        elapsed = round(time.monotonic() - start, 3)
        (out / f"{m['id']}.stdout.log").write_text(stdout, encoding='utf-8')
        (out / f"{m['id']}.stderr.log").write_text(stderr, encoding='utf-8')
        asserts = set(FAIL_LINE.findall(stderr))
        errors = set(ERROR_LINE.findall(stderr))
        if timed_out:
            kill_type = 'timeout'
        elif rc == 0:
            kill_type = 'survivor'
        elif m['killer'] in asserts and m['killer'] not in errors:
            kill_type = 'assertion'
        else:
            kill_type = 'crash'
        rows.append({'id': m['id'], 'guard': m['guard'],
                     'kill_type': kill_type,
                     'killed': rc != 0,
                     'killer_expected': m['killer'],
                     'killer_observed': m['killer'] in asserts,
                     'mutant_source_sha256': mutant_sha256,
                     'started_utc': started_utc,
                     'elapsed_seconds': elapsed,
                     'failing_tests': sorted(asserts | errors)})
        shutil.rmtree(tree, ignore_errors=True)

    shutil.rmtree(tmp, ignore_errors=True)
    summary = {'assertion_killed': sum(r['kill_type'] == 'assertion' for r in rows),
               'crash_killed': sum(r['kill_type'] == 'crash' for r in rows),
               'timeout': sum(r['kill_type'] == 'timeout' for r in rows),
               'survivors': sum(r['kill_type'] == 'survivor' for r in rows),
               'invalid': 0}
    report = {
        'mutant_series': 'A2 M1xx',
        'implementation_sha256': hashlib.sha256(src.encode('utf-8')).hexdigest(),
        'binding': {'tests_digest': _tree_digest(ROOT / 'tests'),
                    'scenarios_digest': _tree_digest(ROOT / 'scenarios'),
                    'protocols_digest': _tree_digest(ROOT / 'protocols'),
                    'frozen_manifest_sha256':
                        hashlib.sha256((ROOT / 'frozen_reference/EvidenceClosure/'
                                       'S9_package_manifest.csv').read_bytes()).hexdigest()},
        'python': platform.python_version(),
        'control_green': True,
        'control_elapsed_seconds': control_elapsed,
        'timeout_seconds': MUTANT_TIMEOUT_SECONDS,
        'mutants': rows,
        'summary': summary,
        'passed': all(r['kill_type'] == 'assertion' for r in rows),
    }
    (out / 'result.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n',
                                     encoding='utf-8')
    for r in rows:
        print(f"{r['id']} killed={r['killed']} killer={r['killer_observed']} {r['guard']}")
    print('passed:', report['passed'])
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
