"""T01-T17 semantic-group suite over the repaired A2 contract.

Each class pins one group of the required-coverage matrix (test ids T01-T17).
The groups map to contract rules R01-R12 through the
test_ids column of the frozen A2_contract_rules.csv. Every case is a synthetic
closure-case variant built in-process; no network or GitHub execution.

T02's old-implementation records (the four wrong CLOSED verdicts) are produced
by the A0 reproduction against the read-only old tree and archived with the
delivery results; this module pins the repaired side of the same four defects.
"""
import copy
import datetime as dt
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scenarios.a2_cases import (_attribution, add_obligation, base_case_a2, build_a2,
                                reseal, coverage_block)
from verifier.closure_audit import sha, sha_text, verify

TEST_IDS = ['tests.test_service.HealthTests.test_health_ok',
            'tests.test_service.HealthTests.test_ready',
            'tests.test_service.VersionTests.test_version']


def two_obligations(second_due='2026-10-20T12:00:00Z', second_gates=None):
    """Source episode plus two finding chains on chained targets."""
    case = base_case_a2()
    add_obligation(case, 'F-01')
    add_obligation(case, 'F-02', target_id='LAB-R3', commit='commit-target-3',
                   parent=['LAB-R2'], due_at=second_due, gates=second_gates)
    return reseal(case)


def _codes(result):
    return set(result['failure_codes'])


class T01LegalNormalPaths(unittest.TestCase):
    """R01/R10: provable no-trigger, legal successors and completed obligations."""

    def test_no_trigger_closes_with_not_applicable(self):
        r = verify(build_a2('N01'))
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertEqual(r['evidence_status'], 'NOT_APPLICABLE')
        self.assertEqual(r['obligations'], [])

    def test_single_completed_obligation(self):
        r = verify(build_a2('N03'))
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertEqual(r['evidence_status'], 'COMPLETED')
        self.assertEqual([o['status'] for o in r['obligations']], ['CLOSED'])

    def test_multiple_completed_obligations(self):
        r = verify(two_obligations())
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertEqual(r['evidence_status'], 'COMPLETED')
        self.assertEqual([o['finding_id'] for o in r['obligations']], ['F-01', 'F-02'])
        self.assertTrue(all(o['status'] == 'CLOSED' for o in r['obligations']))


class T02FourDefects(unittest.TestCase):
    """R04/R05/R07/R08: the four wrong CLOSED paths stay OPEN and hit the clause."""

    def test_c01_arbitrary_requirement_id(self):
        r = verify(build_a2('C01'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_REQUIREMENT_NOT_FOUND', _codes(r))

    def test_c02_target_equals_source(self):
        r = verify(build_a2('C02'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_SAME_AS_SOURCE', _codes(r))

    def test_c03_verification_before_finding(self):
        r = verify(build_a2('C03'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_VERIFICATION_PRECEDES_FINDING', _codes(r))

    def test_c04_unrelated_source_without_evidence(self):
        r = verify(build_a2('C04'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_ATTRIBUTION_UNVERIFIED', _codes(r))


class T03RequirementPrecision(unittest.TestCase):
    """R05: exact entity, revision, creator and acceptance state."""

    def test_arbitrary_id_is_not_found(self):
        r = verify(build_a2('C01'))
        self.assertIn('A2_REQUIREMENT_NOT_FOUND', _codes(r))

    def test_wrong_creator_is_invalid(self):
        c = build_a2('N03')
        c['requirements'][0]['created_by_finding_id'] = 'F-WRONG'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_FINDING_REQUIREMENT_INVALID', _codes(r))

    def test_revision_mismatch(self):
        r = verify(build_a2('C13'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_REQUIREMENT_REVISION_MISMATCH', _codes(r))

    def test_link_stale_revision(self):
        c = build_a2('N03')
        c['findings'][0]['requirement_link']['requirement_revision'] = 1
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_REQUIREMENT_REVISION_MISMATCH', _codes(r))

    def test_unaccepted_requirement(self):
        c = build_a2('N03')
        c['requirements'][0]['status'] = 'PROPOSED'
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_REQUIREMENT_NOT_ACCEPTED', _codes(r))


class T04TargetIdentity(unittest.TestCase):
    """R07: target differs from source, same service, legal successor, present."""

    def test_target_equals_source(self):
        self.assertIn('A2_TARGET_SAME_AS_SOURCE', _codes(verify(build_a2('C02'))))

    def test_wrong_service(self):
        c = build_a2('N03')
        c['episodes'][1]['service_id'] = 'other-service'
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_IDENTITY_UNKNOWN', _codes(r))

    def test_missing_target_episode(self):
        c = build_a2('N03')
        c['findings'][0]['target']['episode_id'] = 'LAB-NOPE'
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_EPISODE_NOT_FOUND', _codes(r))

    def test_unsupported_relation(self):
        self.assertIn('A2_TARGET_RELATION_UNSUPPORTED', _codes(verify(build_a2('C06'))))

    def test_released_before_source_cutoff(self):
        c = build_a2('N03')
        c['episodes'][1]['released_at'] = '2026-10-19T09:00:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_NOT_LEGAL_SUCCESSOR', _codes(r))


class T05TargetIntegrity(unittest.TestCase):
    """R11: every pinned target item is required; booleans cannot substitute."""

    def test_missing_gates(self):
        r = verify(build_a2('C14'))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_GATES_MISSING', _codes(r))

    def test_manifest_digest_disagreement(self):
        r = verify(build_a2('C15'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_MANIFEST_INVALID', _codes(r))

    def test_skipped_tests_break_coverage(self):
        self.assertIn('A2_TARGET_COVERAGE_INVALID', _codes(verify(build_a2('C08'))))

    def test_embedded_stdout_mismatch_is_rejected(self):
        c = build_a2('N03')
        cov = c['episodes'][1]['coverage']
        cov['stdout'] = cov['stdout'] + 'extra line\n'
        c['test_runs'][0]['stdout'] = cov['stdout']
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_ORIGINAL_MISMATCH', _codes(r))

    def test_typed_test_stdout_is_verified(self):
        c = build_a2('N03')
        c['test_runs'][0]['stdout'] = c['test_runs'][0]['stdout'] + 'extra line\n'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_ORIGINAL_MISMATCH', _codes(r))

    def test_population_attestation_is_required(self):
        c = build_a2('N03')
        c['episodes'][1]['population'].pop('attestation')
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_HISTORY_INCOMPLETE', _codes(r))

    def test_stdout_digest_must_be_valid(self):
        self.assertIn('A2_TARGET_UNIT_RUN_INVALID', _codes(verify(build_a2('C09'))))

    def test_missing_coverage_is_nfi(self):
        c = build_a2('N03')
        c['episodes'][1]['coverage'] = {}
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_ORIGINAL_MISSING', _codes(r))

    def test_test_id_list_must_match_tests_run(self):
        c = build_a2('N03')
        cov = coverage_block(test_ids=TEST_IDS[:2])
        cov['tests_run'] = 3
        c['episodes'][1]['coverage'] = cov
        c['test_runs'][0].update({'exit_code': 0, 'tests_run': 3,
                                  'stdout': cov['stdout'],
                                  'stdout_sha256': cov['stdout_sha256']})
        c['findings'][0]['target']['declared'].update({'coverage_complete': False,
                                                       'closed': False})
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_UNIT_RUN_INVALID', _codes(r))

    def test_declared_false_against_green_evidence_is_mismatch(self):
        c = build_a2('N03')
        c['findings'][0]['target']['declared'] = {
            k: False for k in ('manifest_complete', 'coverage_complete',
                               'selected_path_valid', 'closed', 'test_passed')}
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_DECLARATION_MISMATCH', _codes(r))


class T06SelectedPath(unittest.TestCase):
    """R06: the exact typed path, not a set of individually valid objects."""

    def test_decision_must_approve_the_target_episode(self):
        c = build_a2('N03')
        c['release_decisions'][0]['episode_id'] = 'LAB-R1'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_SELECTED_PATH_MISMATCH', _codes(r))

    def test_build_must_contain_the_selected_change(self):
        c = build_a2('N03')
        c['builds'][0]['change_ids'] = ['CHG-OTHER']
        r = verify(reseal(c))
        self.assertIn('A2_SELECTED_PATH_MISMATCH', _codes(r))

    def test_every_typed_edge_must_be_named(self):
        c = build_a2('N03')
        c['selected_paths'][0]['edges'] = ['implements', 'triggers']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_SELECTED_PATH_MISSING', _codes(r))

    def test_bare_valid_boolean_without_objects_is_rejected(self):
        c = build_a2('N03')
        c['selected_paths'] = []
        del c['findings'][0]['target']['path_id']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_SELECTED_PATH_MISSING', _codes(r))

    def test_test_run_must_bind_the_selected_build(self):
        c = build_a2('N03')
        c['test_runs'][0]['build_id'] = 'BUILD-OTHER'
        r = verify(reseal(c))
        self.assertIn('A2_SELECTED_PATH_MISMATCH', _codes(r))


class T07TimeBoundaries(unittest.TestCase):
    """R08: frozen inequalities, boundary equality allowed where fixed."""

    def test_verification_precedes_finding(self):
        self.assertIn('A2_TARGET_VERIFICATION_PRECEDES_FINDING', _codes(verify(build_a2('C03'))))

    def test_verification_after_audit_is_not_yet_visible(self):
        c = build_a2('N03')
        c['findings'][0]['target']['verified_at'] = '2026-10-22T00:00:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_VERIFICATION_NOT_YET_VISIBLE', _codes(r))

    def test_creation_equals_acceptance_is_legal(self):
        c = build_a2('N03')
        c['requirements'][0]['accepted_at'] = c['requirements'][0]['created_at']
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'CLOSED')

    def test_merge_before_acceptance_breaks_order(self):
        c = build_a2('N03')
        c['changes'][0]['merged_at'] = '2026-10-19T13:30:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_SELECTED_PATH_TEMPORAL_ORDER', _codes(r))

    def test_target_gate_after_target_cutoff(self):
        c = build_a2('N03')
        c['episodes'][1]['gates'][0]['evaluated_at'] = '2026-10-20T09:30:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('GATE_POST_CUTOFF', _codes(r))


class T08UnknownStates(unittest.TestCase):
    """R07/R08: PENDING, NFI, due-and-failed and unknown attribution stay distinct."""

    def test_not_yet_due_is_pending(self):
        c = build_a2('N03')
        c['episodes'][1]['gates'][0]['status'] = 'FAIL'
        c['findings'][0]['target']['due_at'] = '2027-01-01T00:00:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['evidence_status'], 'PENDING')
        self.assertEqual(r['obligations'][0]['status'], 'PENDING')

    def test_early_completion_before_due_is_completed(self):
        c = build_a2('N03')
        c['findings'][0]['target']['due_at'] = '2027-01-01T00:00:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertEqual(r['obligations'][0]['status'], 'CLOSED')

    def test_not_due_with_insufficient_evidence_stays_nfi(self):
        c = build_a2('N03')
        c['episodes'][1]['coverage'] = {}
        c['findings'][0]['target']['due_at'] = '2027-01-01T00:00:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertNotEqual(r['obligations'][0]['status'], 'PENDING')

    def test_due_without_decisive_evidence_is_nfi(self):
        c = build_a2('N03')
        c['episodes'][1]['coverage'] = {}
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')

    def test_due_with_failed_verification(self):
        r = verify(build_a2('A203'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_COVERAGE_INVALID', _codes(r))

    def test_fabricated_attribution_evidence_is_rejected(self):
        c = build_a2('C16')
        record = c['attributions'][0]
        record['evidence']['payload']['record_id'] = 'REG-TAMPERED'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_ATTRIBUTION_EVIDENCE_INVALID', _codes(r))

    def test_unknown_attribution_is_nfi(self):
        r = verify(build_a2('U02'))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_UNRESOLVED_SOURCE_ATTRIBUTION', _codes(r))


class T09ScopeAndEmptySets(unittest.TestCase):
    """R03/R04: unknown is not empty; evidence-backed unrelated is allowed."""

    def test_empty_findings_requires_complete_observation(self):
        c = build_a2('N01')
        c['scope']['finding_observation_complete'] = False
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_FINDING_SCOPE_NOT_ATTESTED', _codes(r))

    def test_unattested_collector(self):
        self.assertIn('A1_SCOPE_NOT_ATTESTED', _codes(verify(build_a2('U01'))))

    def test_evidence_backed_unrelated_exclusion(self):
        r = verify(build_a2('C16'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r.get('attribution_exclusions', []), [])
        self.assertIn('A2_ATTRIBUTION_SELF_ATTESTED', _codes(r))

    def test_self_declared_exclusion_is_rejected(self):
        r = verify(build_a2('C17'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_UNRELATED_ATTRIBUTION_INVALID', _codes(r))


class T10MultipleObligations(unittest.TestCase):
    """R10: aggregation keeps every obligation and its state."""

    def test_completed_plus_pending(self):
        r = verify(two_obligations(
            second_due='2027-01-01T00:00:00Z',
            second_gates=[{'gate_id': 'unit', 'required': True, 'status': 'FAIL',
                           'evaluated_at': '2026-10-20T08:40:00Z'}]))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['evidence_status'], 'PENDING')
        statuses = {o['finding_id']: o['status'] for o in r['obligations']}
        self.assertEqual(statuses, {'F-01': 'CLOSED', 'F-02': 'PENDING'})

    def test_duplicate_finding_identity_is_not_dropped(self):
        c = two_obligations()
        c['findings'][1]['finding_id'] = 'F-01'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_FINDING_IDENTITY_CONFLICT', _codes(r))
        self.assertEqual(len(r['obligations']), 1)
        self.assertEqual(r['obligations'][0]['finding_id'], 'F-01')
        self.assertEqual(r['obligations'][0]['status'], 'OPEN')

    def test_declared_aggregate_drift(self):
        self.assertIn('A2_OBLIGATION_AGGREGATION_INVALID', _codes(verify(build_a2('C12'))))


class T11HistoricalComparison(unittest.TestCase):
    """R01/R09/R11: stored history is recomputed; both mismatch directions block."""

    def test_stored_false_recompute_true_mismatch(self):
        r = verify(build_a2('C11'))
        self.assertFalse(r['audit_closed_as_of'])
        self.assertFalse(r['historical_recompute']['match'])
        self.assertIn('A2_HISTORICAL_RECOMPUTE_MISMATCH', _codes(r))

    def test_stored_true_recompute_false_mismatch(self):
        c = build_a2('B01')
        _complete_chain(c)
        c['stored_historical'] = {'closed': True, 'cutoff': '2026-10-19T10:00:00Z'}
        r = verify(c)
        self.assertFalse(r['audit_closed_as_of'])
        self.assertFalse(r['historical_recompute']['recomputed_closed'])
        self.assertIn('A2_HISTORICAL_RECOMPUTE_MISMATCH', _codes(r))

    def test_consistent_open_history_is_retained(self):
        c = build_a2('B01')
        _complete_chain(c)
        c['stored_historical'] = {'closed': False, 'cutoff': '2026-10-19T10:00:00Z'}
        r = verify(c)
        self.assertTrue(r['historical_recompute']['match'])
        self.assertFalse(r['historical_closed_as_of'])
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['obligations'][0]['status'], 'CLOSED')


def _complete_chain(case):
    """Attach one fully-green target chain to an already-sealed source case."""
    add_obligation(case, 'F-01')
    return reseal(case)


class T12InputBinding(unittest.TestCase):
    """R02: pinned-input digests detect drift, including under unchanged labels."""

    def test_post_seal_gate_change_is_detected(self):
        r = verify(build_a2('C10'))
        self.assertIn('A2_INPUT_BINDING_INVALID', _codes(r))
        self.assertIn('GATE_REQUIRED_FAILED', _codes(r))

    def test_content_drift_under_same_version_label(self):
        c = build_a2('N03')
        c['policy']['waiver_approvers'] = list(c['policy']['waiver_approvers']) + ['intruder']
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_INPUT_BINDING_INVALID', _codes(r))


class T13HistoricalChain(unittest.TestCase):
    """R09: later episodes never rewrite an earlier verdict."""

    def test_intermediate_episode_on_the_line(self):
        r = verify(build_a2('C05'))
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertTrue(r['historical_closed_as_of'])

    def test_later_success_cannot_mask_historical_error(self):
        c = build_a2('B01')
        _complete_chain(c)
        r = verify(c)
        self.assertFalse(r['audit_closed_as_of'])
        self.assertFalse(r['historical_closed_as_of'])
        self.assertIn('GATE_REQUIRED_FAILED', _codes(r))


class T14OutputAndCli(unittest.TestCase):
    """R12: exit codes and output payloads are pinned, not just exit 0."""

    def _cli(self, payload, allow_open=False):
        tmp = Path(tempfile.mkdtemp(prefix='a2-cli-'))
        src, dst = tmp / 'case.json', tmp / 'result.json'
        src.write_text(payload if isinstance(payload, str) else json.dumps(payload),
                       encoding='utf-8')
        cmd = [sys.executable, '-B', '-m', 'verifier.closure_audit',
               '--input', str(src), '--output', str(dst)]
        if allow_open:
            cmd.append('--allow-open')
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        return p.returncode, (json.loads(dst.read_text(encoding='utf-8')) if dst.is_file() else None)

    def test_closed_exits_zero(self):
        rc, out = self._cli(build_a2('N01'))
        self.assertEqual(rc, 0)
        self.assertEqual(out['machine_decision'], 'CLOSED')

    def test_strict_open_exits_two_and_allow_open_exits_zero(self):
        rc, out = self._cli(build_a2('A101'))
        self.assertEqual(rc, 2)
        self.assertEqual(out['machine_decision'], 'OPEN')
        rc, out = self._cli(build_a2('A101'), allow_open=True)
        self.assertEqual(rc, 0)
        self.assertEqual(out['machine_decision'], 'OPEN')

    def test_unsupported_schema_exits_three(self):
        rc, out = self._cli({'schema_version': 'X-future-9'})
        self.assertEqual(rc, 3)
        self.assertIn('A2_UNSUPPORTED_SCHEMA', out['failure_codes'])

    def test_invalid_input_exits_three(self):
        rc, out = self._cli('{not json')
        self.assertEqual(rc, 3)
        self.assertIn('INPUT_INVALID', out['failure_codes'])


def _shift_times(value):
    """Rewrite every UTC timestamp to the +08:00 representation of the same instant."""
    if isinstance(value, str) and len(value) == 20 and value.endswith('Z') \
            and value[4] == '-' and value[10] == 'T':
        stamp = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
        return stamp.astimezone(dt.timezone(dt.timedelta(hours=8))).isoformat()
    if isinstance(value, dict):
        return {k: _shift_times(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_shift_times(v) for v in value]
    return value


def _redigest(case):
    """Recompute the payload self-digests that cover rewritten timestamps."""
    case['scope']['collector_attestation']['inventory_sha256'] = sha(case['raw_signals'])
    snap = case['snapshot']
    snap['current_payload'] = copy.deepcopy(snap['frozen_payload'])
    snap['frozen_sha256'] = sha(snap['frozen_payload'])
    for ep in case.get('episodes') or []:
        ep['snapshot']['sha256'] = sha(ep['snapshot']['payload'])
    return case


class T15Determinism(unittest.TestCase):
    """R12: same frozen input, same result; timezone-equivalent inputs agree."""

    def test_repeated_verification_is_stable(self):
        case = build_a2('N03')
        before = json.dumps(case, sort_keys=True)
        r1 = verify(case)
        r2 = verify(case)
        self.assertEqual(r1, r2)
        self.assertEqual(json.dumps(case, sort_keys=True), before)

    def test_timezone_equivalent_input_is_equivalent(self):
        base = verify(build_a2('N03'))
        shifted = reseal(_redigest(_shift_times(build_a2('N03'))))
        r = verify(shifted)
        self.assertEqual(r['machine_decision'], base['machine_decision'])
        self.assertEqual(r['evidence_status'], base['evidence_status'])
        self.assertEqual(r['failure_codes'], base['failure_codes'])
        self.assertEqual([o['status'] for o in r['obligations']],
                         [o['status'] for o in base['obligations']])


class T16InheritedSourceProtection(unittest.TestCase):
    """R03/R08: A1 guards still fire under the closure-case schema."""

    A1_EXPECTATIONS = {
        'A101': 'A1_EFFECTIVE_DISPOSITION_COUNT',
        'A102': 'A1_EFFECTIVE_DISPOSITION_COUNT',
        'A103': 'A1_UNRESOLVED_SIGNAL',
        'A104': 'A1_UNAUTHORIZED_EXCLUSION',
        'A105': 'A1_SIGNAL_DIGEST_INVALID',
        'A201': 'A1_LATE_SIGNAL',
        'U01': 'A1_SCOPE_NOT_ATTESTED',
        'B01': 'GATE_REQUIRED_FAILED',
        'B02': 'ARTIFACT_DIGEST_MISMATCH',
    }

    def test_a1_guards_survive_the_new_schema(self):
        for sid, code in self.A1_EXPECTATIONS.items():
            with self.subTest(scenario=sid):
                r = verify(build_a2(sid))
                self.assertEqual(r['machine_decision'], 'OPEN')
                self.assertIn(code, _codes(r))

    def test_duplicate_raw_signal_identity(self):
        c = build_a2('N01')
        c['raw_signals'].append(copy.deepcopy(c['raw_signals'][0]))
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A1_DUPLICATE_RAW_ID', _codes(r))


if __name__ == '__main__':
    unittest.main()


class T17AdversarialGuards(unittest.TestCase):
    """Adversarial guards: each bypass class has a named test that stays red."""

    def test_zeroed_stdout_digest_is_rejected(self):
        c = build_a2('N03')
        c['episodes'][1]['coverage']['stdout_sha256'] = 'sha256:' + '0' * 64
        c['test_runs'][0]['stdout_sha256'] = 'sha256:' + '0' * 64
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_ORIGINAL_MISMATCH', _codes(r))

    def test_target_cutoff_before_selected_path_is_rejected(self):
        c = build_a2('N03')
        c['episodes'][1]['cutoff'] = '2026-10-19T16:10:00Z'
        c['episodes'][1]['released_at'] = '2026-10-19T16:10:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('GATE_POST_CUTOFF', _codes(r))

    def test_target_cutoff_after_audit_is_not_visible(self):
        c = build_a2('N03')
        late = '2026-10-22T00:00:00Z'
        c['episodes'][1].update({'cutoff': late, 'released_at': late})
        c['episodes'][1]['snapshot']['payload']['generated_at'] = late
        c['episodes'][1]['snapshot']['sha256'] = sha(c['episodes'][1]['snapshot']['payload'])
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_VERIFICATION_NOT_YET_VISIBLE', _codes(r))

    def test_snapshot_generated_after_cutoff_is_rejected(self):
        c = build_a2('N03')
        snap = c['episodes'][1]['snapshot']
        snap['payload']['generated_at'] = '2026-10-20T09:30:00Z'
        snap['sha256'] = sha(snap['payload'])
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_TIME_INCOMPLETE', _codes(r))

    def test_source_cutoff_must_match_pinned_episode(self):
        c = build_a2('N03')
        c['source_cutoff'] = '2026-10-18T10:00:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_CUTOFF_INCONSISTENT', _codes(r))

    def test_every_selected_change_must_precede_the_build(self):
        c = build_a2('N03')
        extra = copy.deepcopy(c['changes'][0])
        extra['change_id'] = 'CHG-SECOND'
        extra['merged_at'] = '2026-10-19T16:30:00Z'
        c['changes'].append(extra)
        c['builds'][0]['change_ids'].append('CHG-SECOND')
        c['selected_paths'][0]['change_ids'].append('CHG-SECOND')
        c['release_decisions'][0]['change_ids'].append('CHG-SECOND')
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_SELECTED_PATH_TEMPORAL_ORDER', _codes(r))

    def test_missing_typed_revision_is_rejected(self):
        c = build_a2('N03')
        del c['requirements'][0]['revision']
        del c['requirements'][0]['accepted_revision']
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_REQUIREMENT_NOT_ACCEPTED', _codes(r))

    def test_target_without_lineage_is_rejected(self):
        c = build_a2('N03')
        c['episodes'][1]['parent_episode_ids'] = []
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_RELATION_UNSUPPORTED', _codes(r))

    def test_build_source_commit_must_match_the_manifest(self):
        c = build_a2('N03')
        c['builds'][0]['source_commit'] = 'commit-other'
        c['episodes'][1]['manifest']['payload']['source_commit'] = 'commit-target-2'
        c['episodes'][1]['manifest']['sha256'] = sha(c['episodes'][1]['manifest']['payload'])
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_COMMIT_BINDING_MISMATCH', _codes(r))

    def test_missing_stored_declaration_is_rejected(self):
        c = build_a2('N03')
        c.pop('stored_historical')
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_HISTORICAL_DECLARATION_MISSING', _codes(r))

    def test_unknown_acceptance_principal_is_rejected(self):
        c = build_a2('N03')
        c['requirements'][0]['accepted_by'] = 'stranger'
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_PRINCIPAL_UNKNOWN', _codes(r))

    def test_snapshot_payload_cutoff_must_match_the_source_cutoff(self):
        c = build_a2('N03')
        c['snapshot']['frozen_payload']['cutoff'] = '2026-10-18T10:00:00Z'
        c['snapshot']['current_payload'] = copy.deepcopy(c['snapshot']['frozen_payload'])
        c['snapshot']['frozen_sha256'] = sha(c['snapshot']['frozen_payload'])
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_CUTOFF_INCONSISTENT', _codes(r))

    def test_snapshot_payload_release_must_match_the_audited_release(self):
        c = build_a2('N03')
        c['snapshot']['frozen_payload']['release_id'] = 'LAB-R9'
        c['snapshot']['current_payload'] = copy.deepcopy(c['snapshot']['frozen_payload'])
        c['snapshot']['frozen_sha256'] = sha(c['snapshot']['frozen_payload'])
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_CUTOFF_INCONSISTENT', _codes(r))

    def test_unknown_release_decision_approver_is_rejected(self):
        c = build_a2('N03')
        c['release_decisions'][0]['approved_by'] = 'stranger'
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_PRINCIPAL_UNKNOWN', _codes(r))

    def test_change_without_commit_identity_is_rejected(self):
        c = build_a2('N03')
        extra = copy.deepcopy(c['changes'][0])
        extra['change_id'] = 'CHG-SECOND'
        del extra['commit']
        c['changes'].append(extra)
        c['builds'][0]['change_ids'].append('CHG-SECOND')
        c['selected_paths'][0]['change_ids'].append('CHG-SECOND')
        c['release_decisions'][0]['change_ids'].append('CHG-SECOND')
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_COMMIT_BINDING_MISMATCH', _codes(r))

    def test_population_disposition_after_target_cutoff_is_rejected(self):
        c = build_a2('N03')
        c['episodes'][1]['population']['dispositions'][0]['decision_time'] = '2026-10-20T09:30:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_POPULATION_INCONSISTENT', _codes(r))

    def test_waiver_approver_must_be_valid_at_the_recorded_time(self):
        c = build_a2('N02')
        for row in c['principals']:
            if row['principal_id'] == 'release-manager':
                row['valid_from'] = '2026-12-01T00:00:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_PRINCIPAL_NOT_VALID', _codes(r))

    def test_target_without_commit_identity_is_lineage_missing(self):
        c = build_a2('N03')
        del c['episodes'][1]['commit']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_LINEAGE_MISSING', _codes(r))

    def test_untyped_path_revision_is_rejected(self):
        c = build_a2('N03')
        del c['selected_paths'][0]['requirement_revision']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_REVISION_MISSING', _codes(r))

    def test_attribution_without_embedded_payload_is_nfi(self):
        c = build_a2('N03')
        c['findings'][0]['source_release_id'] = 'LAB-OTHER-RELEASE'
        c['attributions'] = [_attribution('F-01', 'INDEPENDENT_RECORD', 'LAB-OTHER-RELEASE')]
        del c['attributions'][0]['evidence']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_ATTRIBUTION_EVIDENCE_UNVERIFIED', _codes(r))

    def test_typed_registries_join_the_input_binding(self):
        c = build_a2('N03')
        c['test_runs'][0]['started_at'] = '2026-10-19T16:20:00Z'
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_INPUT_BINDING_INVALID', _codes(r))

    def test_intermediate_episode_corruption_blocks(self):
        r = verify(build_a2('C18'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_INTERMEDIATE_HISTORY_INVALID', _codes(r))

    def test_target_population_orphan_disposition_blocks(self):
        r = verify(build_a2('C19'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_POPULATION_INCONSISTENT', _codes(r))

    def test_policy_version_conflict_blocks(self):
        r = verify(build_a2('C20'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_POLICY_VERSION_MISMATCH', _codes(r))

    def test_self_consistent_attribution_stays_nfi(self):
        r = verify(build_a2('C16'))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_ATTRIBUTION_SELF_ATTESTED', _codes(r))

    def test_selected_path_after_target_cutoff_is_rejected(self):
        c = build_a2('N03')
        c['release_decisions'][0]['approved_at'] = '2026-10-20T09:30:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_SELECTED_PATH_TEMPORAL_ORDER', _codes(r))

    def test_target_commit_without_anchor_is_rejected(self):
        c = build_a2('N03')
        c['episodes'][1]['commit'] = 'commit-anchor-9'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_COMMIT_BINDING_MISMATCH', _codes(r))

    @staticmethod
    def _anchor_evidence(src, commit, exit_code=0, changed=()):
        payload = {
            'source_commit': src, 'episode_commit': commit,
            'ancestry_command': ['git', 'merge-base', '--is-ancestor', src, commit],
            'ancestry_exit_code': exit_code,
            'app_diff_command': ['git', 'diff', '--name-only', src, commit, '--', 'app'],
            'app_diff_exit_code': 0,
            'app_changed_files': list(changed)}
        return {'payload': payload, 'sha256': sha(payload)}

    def test_target_commit_with_anchor_evidence_is_legal(self):
        c = build_a2('N03')
        c['episodes'][1]['commit'] = 'commit-anchor-9'
        c['episodes'][1]['anchor'] = self._anchor_evidence(
            'commit-target-2', 'commit-anchor-9')
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'CLOSED')

    def test_anchor_boolean_only_claims_are_rejected(self):
        c = build_a2('N03')
        c['episodes'][1]['commit'] = 'commit-anchor-9'
        c['episodes'][1]['anchor'] = {'source_is_ancestor': True, 'app_unchanged': True}
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_COMMIT_BINDING_MISMATCH', _codes(r))

    def test_anchor_evidence_must_prove_ancestry(self):
        c = build_a2('N03')
        c['episodes'][1]['commit'] = 'commit-anchor-9'
        c['episodes'][1]['anchor'] = self._anchor_evidence(
            'commit-target-2', 'commit-anchor-9', exit_code=1)
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_COMMIT_BINDING_MISMATCH', _codes(r))

    def test_anchor_evidence_must_show_unchanged_application(self):
        c = build_a2('N03')
        c['episodes'][1]['commit'] = 'commit-anchor-9'
        c['episodes'][1]['anchor'] = self._anchor_evidence(
            'commit-target-2', 'commit-anchor-9', changed=['app/service.py'])
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_COMMIT_BINDING_MISMATCH', _codes(r))

    def test_anchor_evidence_digest_must_match(self):
        c = build_a2('N03')
        c['episodes'][1]['commit'] = 'commit-anchor-9'
        c['episodes'][1]['anchor'] = self._anchor_evidence(
            'commit-target-2', 'commit-anchor-9')
        c['episodes'][1]['anchor']['sha256'] = 'sha256:' + '0' * 64
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_COMMIT_BINDING_MISMATCH', _codes(r))

    def test_unparseable_stdout_original_is_nfi(self):
        c = build_a2('N03')
        cov = c['episodes'][1]['coverage']
        cov['stdout'] = 'not a unittest report\n'
        cov['stdout_sha256'] = sha_text(cov['stdout'])
        c['test_runs'][0]['stdout'] = cov['stdout']
        c['test_runs'][0]['stdout_sha256'] = cov['stdout_sha256']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_ORIGINAL_UNPARSEABLE', _codes(r))

    def test_intermediate_service_mismatch_blocks(self):
        c = build_a2('C05')
        c['episodes'][1]['service_id'] = 'other-service'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_INTERMEDIATE_HISTORY_INVALID', _codes(r))

    def test_intermediate_gate_after_cutoff_blocks(self):
        c = build_a2('C05')
        c['episodes'][1]['gates'][0]['evaluated_at'] = '2027-01-01T00:00:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_INTERMEDIATE_HISTORY_INVALID', _codes(r))

    def test_intermediate_waiver_requires_valid_approver(self):
        c = build_a2('C05')
        c['episodes'][1]['gates'][0] = {
            'gate_id': 'unit', 'required': True, 'status': 'WAIVED',
            'evaluated_at': '2026-10-19T17:40:00Z',
            'waiver': {'approved_by': 'stranger',
                       'approved_at': '2026-10-19T17:45:00Z'}}
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_PRINCIPAL_UNKNOWN', _codes(r))

    def test_intermediate_waiver_with_valid_approver_is_legal(self):
        c = build_a2('C05')
        c['episodes'][1]['gates'][0] = {
            'gate_id': 'unit', 'required': True, 'status': 'WAIVED',
            'evaluated_at': '2026-10-19T17:40:00Z',
            'waiver': {'approved_by': 'release-manager',
                       'approved_at': '2026-10-19T17:45:00Z'}}
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'CLOSED')

    def test_target_release_after_its_own_cutoff_is_rejected(self):
        c = build_a2('N03')
        c['episodes'][1]['released_at'] = '2026-10-20T10:00:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_TIME_INCOMPLETE', _codes(r))

    def test_target_attestation_requires_evidence_fields(self):
        c = build_a2('N03')
        del c['episodes'][1]['population']['attestation']['query_rule_hash']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_HISTORY_INCOMPLETE', _codes(r))

    def test_authorized_exclusion_requires_policy_authority(self):
        c = build_a2('N03')
        row = c['episodes'][1]['population']['dispositions'][0]
        row.update({'decision': 'AUTHORIZED_EXCLUDED', 'authorized': True,
                    'actor': 'qa', 'reason': 'policy exclusion'})
        c['episodes'][1]['population']['candidates'][0]['state'] = 'EXCLUDED'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_POPULATION_INCONSISTENT', _codes(r))

    def test_authorized_exclusion_requires_the_authorized_flag(self):
        c = build_a2('N03')
        row = c['episodes'][1]['population']['dispositions'][0]
        row.update({'decision': 'AUTHORIZED_EXCLUDED', 'actor': 'qa-lead',
                    'authorized': False, 'reason': 'policy exclusion'})
        c['episodes'][1]['population']['candidates'][0]['state'] = 'EXCLUDED'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_POPULATION_INCONSISTENT', _codes(r))

    def test_authorized_exclusion_requires_a_reason(self):
        c = build_a2('N03')
        row = c['episodes'][1]['population']['dispositions'][0]
        row.update({'decision': 'AUTHORIZED_EXCLUDED', 'authorized': True,
                    'actor': 'qa-lead', 'reason': '   '})
        c['episodes'][1]['population']['candidates'][0]['state'] = 'EXCLUDED'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_POPULATION_INCONSISTENT', _codes(r))

    def test_authorized_exclusion_by_policy_authority_is_legal(self):
        c = build_a2('N03')
        row = c['episodes'][1]['population']['dispositions'][0]
        row.update({'decision': 'AUTHORIZED_EXCLUDED', 'authorized': True,
                    'actor': 'qa-lead', 'reason': 'policy-backed exclusion'})
        c['episodes'][1]['population']['candidates'][0]['state'] = 'EXCLUDED'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'CLOSED')

    def test_candidate_must_bind_the_effective_disposition(self):
        c = build_a2('N03')
        pop = c['episodes'][1]['population']
        pop['dispositions'].append({'disposition_id': 'TDISP-ALT',
                                     'signal_id': 'TGT-001',
                                     'decision': 'RESOLVED',
                                     'decision_time': '2026-10-20T08:20:00Z',
                                     'actor': 'qa', 'authorized': True,
                                     'effective': False, 'reason': 'duplicate triage'})
        pop['candidates'][0]['disposition_id'] = 'TDISP-ALT'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_POPULATION_INCONSISTENT', _codes(r))

    def test_target_snapshot_identity_must_match(self):
        c = build_a2('N03')
        snap = c['episodes'][1]['snapshot']
        snap['payload']['release_id'] = 'LAB-R9'
        snap['payload']['service'] = 'other-service'
        snap['sha256'] = sha(snap['payload'])
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_IDENTITY_UNKNOWN', _codes(r))

    def test_source_episode_identity_must_match_scope(self):
        c = build_a2('N03')
        c['episodes'][0]['service_id'] = 'other-service'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_SOURCE_IDENTITY_UNKNOWN', _codes(r))

    def test_intermediate_history_declaration_mismatch_blocks(self):
        c = build_a2('C05')
        c['episodes'][1]['history'] = {'closed': False}
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_INTERMEDIATE_HISTORY_INVALID', _codes(r))

    def test_intermediate_snapshot_after_cutoff_blocks(self):
        c = build_a2('C05')
        snap = c['episodes'][1]['snapshot']
        snap['payload']['generated_at'] = '2027-01-01T00:00:00Z'
        snap['sha256'] = sha(snap['payload'])
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_INTERMEDIATE_HISTORY_INVALID', _codes(r))

    def test_intermediate_population_must_be_closed(self):
        c = build_a2('C05')
        pop = c['episodes'][1]['population']
        pop['inventory'] = []
        pop['dispositions'] = []
        pop['candidates'] = []
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_INTERMEDIATE_HISTORY_INVALID', _codes(r))

    def test_duplicate_ran_lines_are_rejected(self):
        c = build_a2('N03')
        cov = c['episodes'][1]['coverage']
        cov['stdout'] = 'Ran 3 tests in 0.1s\n' + cov['stdout']
        cov['stdout_sha256'] = sha_text(cov['stdout'])
        c['test_runs'][0]['stdout'] = cov['stdout']
        c['test_runs'][0]['stdout_sha256'] = cov['stdout_sha256']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_ORIGINAL_UNPARSEABLE', _codes(r))

    def test_contradictory_stdout_segments_are_rejected(self):
        c = build_a2('N03')
        cov = c['episodes'][1]['coverage']
        cov['stdout'] = cov['stdout'] + 'FAILED (failures=1)\n'
        cov['stdout_sha256'] = sha_text(cov['stdout'])
        c['test_runs'][0]['stdout'] = cov['stdout']
        c['test_runs'][0]['stdout_sha256'] = cov['stdout_sha256']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_ORIGINAL_UNPARSEABLE', _codes(r))

    def test_trailing_noise_after_summary_is_rejected(self):
        c = build_a2('N03')
        cov = c['episodes'][1]['coverage']
        cov['stdout'] = cov['stdout'] + 'trailing noise\n'
        cov['stdout_sha256'] = sha_text(cov['stdout'])
        c['test_runs'][0]['stdout'] = cov['stdout']
        c['test_runs'][0]['stdout_sha256'] = cov['stdout_sha256']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_ORIGINAL_UNPARSEABLE', _codes(r))

    def test_audit_drift_keeps_source_history(self):
        c = build_a2('N03')
        c['requirements'][0]['accepted_by'] = 'stranger-2'
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_INPUT_BINDING_INVALID', _codes(r))
        self.assertTrue(r['historical_closed_as_of'])
        self.assertTrue(r['historical_recompute']['match'])

    def test_line_outcome_contradicts_summary_is_rejected(self):
        c = build_a2('N03')
        cov = c['episodes'][1]['coverage']
        lines = cov['stdout'].splitlines()
        for index, line in enumerate(lines):
            if line.rstrip().endswith('... ok'):
                lines[index] = line.rstrip()[:-2] + 'FAIL'
                break
        cov['stdout'] = '\n'.join(lines) + '\n'
        cov['stdout_sha256'] = sha_text(cov['stdout'])
        c['test_runs'][0]['stdout'] = cov['stdout']
        c['test_runs'][0]['stdout_sha256'] = cov['stdout_sha256']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_ORIGINAL_UNPARSEABLE', _codes(r))

    @staticmethod
    def _inclusion(change_commit, src_commit, exit_code=0):
        payload = {'change_commit': change_commit, 'source_commit': src_commit,
                   'command': ['git', 'merge-base', '--is-ancestor',
                               change_commit, src_commit],
                   'exit_code': exit_code}
        return {'payload': payload, 'sha256': sha(payload)}

    def _multi_change_case(self, commit='commit-other', inclusion=None):
        c = build_a2('N03')
        extra = copy.deepcopy(c['changes'][0])
        extra['change_id'] = 'CHG-SECOND'
        extra['commit'] = commit
        if inclusion is not None:
            extra['inclusion'] = inclusion
        c['changes'].append(extra)
        c['builds'][0]['change_ids'].append('CHG-SECOND')
        c['selected_paths'][0]['change_ids'].append('CHG-SECOND')
        c['release_decisions'][0]['change_ids'].append('CHG-SECOND')
        return c

    def test_multi_change_without_inclusion_evidence_is_nfi(self):
        r = verify(reseal(self._multi_change_case()))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_COMMIT_BINDING_MISMATCH', _codes(r))

    def test_multi_change_with_inclusion_evidence_closes(self):
        c = self._multi_change_case(
            inclusion=self._inclusion('commit-other', 'commit-target-2'))
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'CLOSED')

    def test_multi_change_inclusion_must_prove_ancestry(self):
        c = self._multi_change_case(
            inclusion=self._inclusion('commit-other', 'commit-target-2', exit_code=1))
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_COMMIT_BINDING_MISMATCH', _codes(r))

    def test_anchor_evidence_must_bind_the_commits(self):
        c = build_a2('N03')
        c['episodes'][1]['commit'] = 'commit-anchor-9'
        payload = {
            'source_commit': 'commit-other', 'episode_commit': 'commit-anchor-9',
            'ancestry_command': ['git', 'merge-base', '--is-ancestor',
                                 'commit-target-2', 'commit-anchor-9'],
            'ancestry_exit_code': 0,
            'app_diff_command': ['git', 'diff', '--name-only',
                                 'commit-target-2', 'commit-anchor-9', '--', 'app'],
            'app_diff_exit_code': 0, 'app_changed_files': []}
        c['episodes'][1]['anchor'] = {'payload': payload, 'sha256': sha(payload)}
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_COMMIT_BINDING_MISMATCH', _codes(r))

    def test_findings_entries_must_be_objects(self):
        c = build_a2('N03')
        c['findings'].append(None)
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_FINDING_IDENTITY_INVALID', _codes(r))

    def test_finding_id_must_be_nonempty(self):
        c = build_a2('N03')
        c['findings'][0]['finding_id'] = ''
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_FINDING_IDENTITY_INVALID', _codes(r))

    def test_principal_requires_valid_from(self):
        c = build_a2('N03')
        accepted_by = c['requirements'][0]['accepted_by']
        for row in c['principals']:
            if row['principal_id'] == accepted_by:
                del row['valid_from']
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_PRINCIPAL_RECORD_INVALID', _codes(r))

    def test_signal_ingest_before_event_blocks(self):
        c = build_a2('N03')
        c['episodes'][1]['population']['inventory'][0]['ingest_time'] = \
            '2026-10-20T07:00:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_POPULATION_TIME_INVALID', _codes(r))

    def test_disposition_before_signal_blocks(self):
        c = build_a2('N03')
        c['episodes'][1]['population']['dispositions'][0]['decision_time'] = \
            '2026-10-20T07:00:00Z'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_POPULATION_TIME_INVALID', _codes(r))

    def test_typed_command_mismatch_blocks(self):
        c = build_a2('N03')
        c['test_runs'][0]['command'] = 'echo not-a-unit-suite'
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_SELECTED_PATH_MISMATCH', _codes(r))

    def test_intermediate_snapshot_identity_must_match(self):
        c = build_a2('C05')
        snap = c['episodes'][1]['snapshot']
        snap['payload']['release_id'] = 'LAB-X'
        snap['payload']['service'] = 'other-service'
        snap['sha256'] = sha(snap['payload'])
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_INTERMEDIATE_HISTORY_INVALID', _codes(r))

    def test_legal_two_intermediate_chain_closes(self):
        r = verify(build_a2('C21'))
        self.assertEqual(r['machine_decision'], 'CLOSED')

    def test_inverted_intermediate_chain_blocks(self):
        r = verify(build_a2('C22'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_INTERMEDIATE_HISTORY_INVALID', _codes(r))

    def test_target_policy_version_is_required(self):
        c = build_a2('N03')
        c['episodes'][1]['policy']['version'] = ''
        r = verify(reseal(c))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_HISTORY_INCOMPLETE', _codes(r))

