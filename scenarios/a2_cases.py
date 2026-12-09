"""Build the synthetic verification cases for the successor-path contract.

The base case is a controlled source episode with a full input binding.
Target-side variants populate the episode, requirement, typed path and raw
unit-run records, and every record carries its original bytes inline so the
verifier recomputes closure instead of trusting declared summaries. Every
case here is synthetic; none originates from an archived run.
"""
from __future__ import annotations
import copy
import hashlib

from verifier.closure_audit import sha, sha_text, verify

CUTOFF = '2026-10-19T10:00:00Z'
AUDIT = '2026-10-21T12:00:00Z'
TARGET_CUTOFF = '2026-10-20T09:00:00Z'
TARGET_VERIFIED = '2026-10-20T10:00:00Z'
SOURCE_ARTIFACT = 'sha256:' + 'a1' * 32

TEST_IDS = ['tests.test_service.HealthTests.test_health_ok',
            'tests.test_service.HealthTests.test_ready',
            'tests.test_service.VersionTests.test_version']

PRINCIPALS = [
    {'principal_id': 'qa', 'role': 'on-call reviewer',
     'valid_from': '2026-01-01T00:00:00Z', 'valid_until': '2027-01-01T00:00:00Z'},
    {'principal_id': 'dev', 'role': 'developer',
     'valid_from': '2026-01-01T00:00:00Z', 'valid_until': '2027-01-01T00:00:00Z'},
    {'principal_id': 'release-manager', 'role': 'release authority',
     'valid_from': '2026-01-01T00:00:00Z', 'valid_until': '2027-01-01T00:00:00Z'},
    {'principal_id': 'qa-lead', 'role': 'exclusion authority',
     'valid_from': '2026-01-01T00:00:00Z', 'valid_until': '2027-01-01T00:00:00Z'},
]


def unittest_stdout(test_ids, failures=0, errors=0, skips=0):
    """Render a verbose unittest report with the requested outcome mix."""
    lines = []
    for index, tid in enumerate(test_ids):
        method = tid.split('.')[-1]
        if index < failures:
            outcome = 'FAIL'
        elif index < failures + errors:
            outcome = 'ERROR'
        elif index < failures + errors + skips:
            outcome = "skipped 'environment'"
        else:
            outcome = 'ok'
        lines.append(f'{method} ({tid}) ... {outcome}')
    lines.append('')
    lines.append(f'Ran {len(test_ids)} tests in 0.021s')
    parts = []
    if failures:
        parts.append(f'failures={failures}')
    if errors:
        parts.append(f'errors={errors}')
    if skips:
        parts.append(f'skipped={skips}')
    if failures or errors:
        lines.append('FAILED (' + ', '.join(parts) + ')')
    elif skips:
        lines.append(f'OK (skipped={skips})')
    else:
        lines.append('OK')
    return '\n'.join(lines) + '\n'


def coverage_block(exit_code=None, failures=0, errors=0, skips=0, tests_run=None,
                   test_ids=None, command='python -m unittest discover -s tests -v'):
    ids = list(TEST_IDS if test_ids is None else test_ids)
    if tests_run is None:
        tests_run = len(ids)
    if exit_code is None:
        exit_code = 0 if failures == 0 and errors == 0 else 1
    stdout = unittest_stdout(ids, failures=failures, errors=errors, skips=skips)
    return {
        'command': command,
        'exit_code': exit_code,
        'tests_run': tests_run,
        'test_ids': ids,
        'failures': failures,
        'errors': errors,
        'skips': skips,
        'stdout': stdout,
        'stdout_sha256': sha_text(stdout),
    }


def _gates(base='2026-10-20T08:40:00Z'):
    return [{'gate_id': 'unit', 'required': True, 'status': 'PASS', 'evaluated_at': base},
            {'gate_id': 'scan', 'required': True, 'status': 'PASS',
             'evaluated_at': '2026-10-20T08:45:00Z'}]


def target_population():
    """The target episode's own evidence population, closed before its cutoff."""
    signals, dispositions, candidates = [], [], []
    for ix, tm in enumerate(['07:30:00', '07:40:00']):
        sid = f'TGT-{ix + 1:03d}'
        payload = {'workflow_step': 'target-health', 'signal_no': ix + 1, 'check': 'pass'}
        signals.append({'signal_id': sid, 'source_id': 'ci-health',
                        'event_time': f'2026-10-20T{tm}Z',
                        'ingest_time': f'2026-10-20T{tm}Z', 'payload': payload,
                        'payload_sha256': sha(payload)})
        dispositions.append({'disposition_id': f'TDISP-{ix + 1:03d}', 'signal_id': sid,
                             'decision': 'RESOLVED',
                             'decision_time': '2026-10-20T08:10:00Z',
                             'actor': 'qa', 'authorized': True, 'effective': True,
                             'reason': 'explicit target health PASS'})
        candidates.append({'candidate_id': f'TC-{ix + 1:03d}', 'signal_id': sid,
                           'disposition_id': f'TDISP-{ix + 1:03d}', 'state': 'RESOLVED'})
    return {'inventory': signals, 'dispositions': dispositions, 'candidates': candidates,
            'attestation': {'complete': True,
                            'query_rule_hash': 'sha256:declared-collection-rule',
                            'collector_version': 'e2-lab'}}


def intermediate_population():
    """A closed evidence population for a healthy intermediate episode."""
    signals, dispositions, candidates = [], [], []
    for ix, tm in enumerate(['17:00:00', '17:10:00']):
        sid = f'INT-{ix + 1:03d}'
        payload = {'workflow_step': 'intermediate-health', 'signal_no': ix + 1,
                   'check': 'pass'}
        signals.append({'signal_id': sid, 'source_id': 'ci-health',
                        'event_time': f'2026-10-19T{tm}Z',
                        'ingest_time': f'2026-10-19T{tm}Z', 'payload': payload,
                        'payload_sha256': sha(payload)})
        dispositions.append({'disposition_id': f'IDISP-{ix + 1:03d}', 'signal_id': sid,
                             'decision': 'RESOLVED',
                             'decision_time': '2026-10-19T17:30:00Z',
                             'actor': 'qa', 'authorized': True, 'effective': True,
                             'reason': 'explicit intermediate health PASS'})
        candidates.append({'candidate_id': f'IC-{ix + 1:03d}', 'signal_id': sid,
                           'disposition_id': f'IDISP-{ix + 1:03d}',
                           'state': 'RESOLVED'})
    return {'inventory': signals, 'dispositions': dispositions,
            'candidates': candidates,
            'attestation': {'complete': True,
                            'query_rule_hash': 'sha256:declared-collection-rule',
                            'collector_version': 'e2-lab'}}


def _episode(episode_id, commit, cutoff, released_at, artifact, parent=None,
             gates=None, coverage=None, policy=None, population=None, history=None):
    service = 'closure-service'
    manifest = {'artifact': 'dist/app.pyz', 'sha256': artifact, 'source_commit': commit}
    snapshot = {'release_id': episode_id, 'artifact_sha256': artifact,
                'policy_version': 'P-1', 'generated_at': released_at, 'service': service}
    episode = {
        'episode_id': episode_id, 'service_id': service, 'commit': commit,
        'cutoff': cutoff, 'released_at': released_at,
        'parent_episode_ids': list(parent or []),
        'snapshot': {'payload': snapshot, 'sha256': sha(snapshot)},
        'manifest': {'payload': manifest, 'sha256': sha(manifest)},
        'coverage': coverage or coverage_block(),
        'gates': gates if gates is not None else _gates(),
        'policy_version': 'P-1',
    }
    if policy is not None:
        episode['policy'] = policy
    if population is not None:
        episode['population'] = population
    if history is not None:
        episode['history'] = history
    return episode


def base_case_a2():
    raw, disp, cands = [], [], []
    for ix, (sid, tm) in enumerate([('SIG-001', '09:10:00'), ('SIG-002', '09:15:00'),
                                    ('SIG-003', '09:20:00')]):
        payload = {'workflow_step': 'stage-health', 'signal_no': ix + 1, 'check': 'pass'}
        raw.append({'signal_id': sid, 'source_id': 'ci-health', 'event_time': f'2026-10-19T{tm}Z',
                    'ingest_time': f'2026-10-19T{tm}Z', 'payload': payload,
                    'payload_sha256': sha(payload)})
        disp.append({'disposition_id': f'DISP-{ix+1:03d}', 'signal_id': sid,
                     'decision': 'RESOLVED', 'decision_time': '2026-10-19T09:30:00Z',
                     'actor': 'qa', 'authorized': True, 'effective': True,
                     'reason': 'explicit health PASS'})
        cands.append({'candidate_id': f'C-{ix+1:03d}', 'signal_id': sid,
                      'disposition_id': f'DISP-{ix+1:03d}', 'state': 'RESOLVED'})
    gates = [{'gate_id': 'unit', 'required': True, 'status': 'PASS',
              'evaluated_at': '2026-10-19T09:40:00Z'},
             {'gate_id': 'scan', 'required': True, 'status': 'PASS',
              'evaluated_at': '2026-10-19T09:42:00Z'},
             {'gate_id': 'staging', 'required': True, 'status': 'PASS',
              'evaluated_at': '2026-10-19T09:45:00Z'}]
    frozen = {'release_id': 'LAB-R1', 'cutoff': CUTOFF, 'policy_version': 'P-1',
              'artifact_reference': SOURCE_ARTIFACT}
    case = {
        'schema_version': 'closure-case', 'release_id': 'LAB-R1',
        'source_cutoff': CUTOFF, 'audit_time': AUDIT,
        'policy': {'version': 'P-1', 'waivable_gates': ['scan'],
                   'waiver_approvers': ['release-manager'], 'exclusion_authorities': ['qa-lead']},
        'scope': {'service_id': 'closure-service', 'approved_sources': ['ci-health'],
                  'finding_observation_complete': True,
                  'collector_attestation': {'complete': True,
                                            'query_rule_hash': 'sha256:declared-collection-rule',
                                            'collector_version': 'e2-lab',
                                            'source_type': 'CONTROLLED_SELF_ATTESTED',
                                            'inventory_sha256': ''}},
        'raw_signals': raw, 'dispositions': disp, 'candidates': cands, 'gates': gates,
        'artifact': {'expected_sha256': SOURCE_ARTIFACT, 'deployed_sha256': SOURCE_ARTIFACT},
        'snapshot': {'frozen_payload': frozen, 'frozen_sha256': sha(frozen),
                     'current_payload': copy.deepcopy(frozen),
                     'frozen_at': '2026-10-19T09:55:00Z'},
        'episodes': [_episode('LAB-R1', 'commit-source-1', CUTOFF, CUTOFF, SOURCE_ARTIFACT,
                              gates=gates, coverage=coverage_block())],
        'principals': copy.deepcopy(PRINCIPALS),
        'requirements': [], 'changes': [], 'builds': [], 'test_runs': [],
        'artifacts': [], 'release_decisions': [], 'selected_paths': [],
        'attributions': [], 'findings': [],
        'time_model': 'A2_SYNTHETIC_CONTROLLED',
    }
    case['scope']['collector_attestation']['inventory_sha256'] = sha(raw)
    return case


def _add_target(case, slot='F-01', target_id='LAB-R2', commit='commit-target-2',
                parent=None, gates=None, coverage=None,
                artifact='sha256:' + 'b2' * 32,
                verified_at=TARGET_VERIFIED, declared=None, due_at='2026-10-20T12:00:00Z',
                observed_at='2026-10-19T12:00:00Z',
                requirement_id=None, requirement_revision=2,
                accepted_at='2026-10-19T14:00:00Z',
                policy=None, population=None, history=None):
    """Populate one finding and its complete target evidence chain."""
    if parent is None:
        parent = ['LAB-R1']
    if requirement_id is None:
        requirement_id = f'REQ-{slot}-r2'
    if policy is None:
        policy = {'version': 'P-1', 'waivable_gates': ['scan'],
                  'waiver_approvers': ['release-manager'],
                  'exclusion_authorities': ['qa-lead']}
    if population is None:
        population = target_population()
    if history is None:
        history = {'closed': True}
    ep = _episode(target_id, commit, TARGET_CUTOFF, TARGET_CUTOFF, artifact,
                  parent=parent, gates=gates, coverage=coverage,
                  policy=policy, population=population, history=history)
    case['episodes'].append(ep)
    req = {'requirement_id': requirement_id, 'revision': requirement_revision,
           'created_by_finding_id': slot, 'created_at': '2026-10-19T13:00:00Z',
           'accepted_revision': requirement_revision, 'accepted_at': accepted_at,
           'accepted_by': 'release-manager', 'status': 'ACCEPTED'}
    change = {'change_id': f'CHG-{slot}', 'requirement_id': requirement_id,
              'requirement_revision': requirement_revision, 'commit': commit,
              'merged_at': '2026-10-19T15:00:00Z'}
    build = {'build_id': f'BUILD-{slot}', 'change_ids': [f'CHG-{slot}'],
             'source_commit': commit, 'built_at': '2026-10-19T16:00:00Z',
             'manifest_sha256': ep['manifest']['sha256']}
    test = {'test_run_id': f'TEST-{slot}', 'build_id': f'BUILD-{slot}',
            'command': ep['coverage']['command'],
            'started_at': '2026-10-19T16:30:00Z', 'finished_at': '2026-10-19T16:35:00Z',
            'exit_code': ep['coverage']['exit_code'], 'tests_run': ep['coverage']['tests_run'],
            'test_ids': list(ep['coverage']['test_ids']),
            'failures': ep['coverage']['failures'], 'errors': ep['coverage']['errors'],
            'skips': ep['coverage']['skips'],
            'stdout': ep['coverage']['stdout'],
            'stdout_sha256': ep['coverage']['stdout_sha256']}
    art = {'artifact_id': f'ART-{slot}', 'build_id': f'BUILD-{slot}', 'name': 'app.pyz',
           'size': 1024, 'sha256': artifact}
    decision = {'decision_id': f'DEC-{slot}', 'episode_id': target_id,
                'change_ids': [f'CHG-{slot}'], 'artifact_id': f'ART-{slot}',
                'approved_at': '2026-10-19T17:00:00Z', 'approved_by': 'release-manager'}
    path = {'path_id': f'PATH-{slot}', 'requirement_id': requirement_id,
            'requirement_revision': requirement_revision,
            'change_ids': [f'CHG-{slot}'], 'build_id': f'BUILD-{slot}',
            'test_run_id': f'TEST-{slot}', 'artifact_id': f'ART-{slot}',
            'decision_id': f'DEC-{slot}',
            'edges': ['implements', 'triggers', 'evaluated_by', 'produces',
                      'includes', 'approves']}
    case['requirements'].append(req)
    case['changes'].append(change)
    case['builds'].append(build)
    case['test_runs'].append(test)
    case['artifacts'].append(art)
    case['release_decisions'].append(decision)
    case['selected_paths'].append(path)
    if declared is None:
        declared = {k: True for k in ('manifest_complete', 'coverage_complete',
                                      'selected_path_valid', 'closed', 'test_passed')}
    case['findings'].append({
        'finding_id': slot, 'observed_at': observed_at,
        'source_release_id': 'LAB-R1',
        'requirement_link': {'requirement_id': requirement_id,
                             'created_by_finding_id': slot,
                             'requirement_revision': requirement_revision},
        'target': {'episode_id': target_id, 'path_id': f'PATH-{slot}',
                   'due_at': due_at, 'verified_at': verified_at,
                   'declared': declared},
    })
    return case


def add_obligation(case, slot, **kwargs):
    """Append one more finding/requirement/path chain to a case."""
    return _add_target(case, slot=slot, **kwargs)


def _attribution(slot, basis, source_release_id, recorded_at='2026-10-20T12:00:00Z'):
    """An attribution record with its evidence payload embedded."""
    payload = {'finding_id': slot, 'source_release_id': source_release_id,
               'service_id': 'closure-service', 'recorded_at': recorded_at,
               'record_type': 'release-registry-record',
               'record_id': f'REG-{source_release_id}'}
    return {'finding_id': slot, 'source_release_id': source_release_id,
            'basis': basis, 'recorded_at': recorded_at,
            'evidence': {'payload': payload, 'sha256': sha(payload)}}


def _seal(case):
    """Attach the pinned input binding and the computed historical declaration."""
    sections = ('raw_signals', 'dispositions', 'candidates', 'gates',
                'policy', 'scope', 'artifact', 'snapshot',
                'episodes', 'requirements', 'principals', 'findings', 'attributions',
                'changes', 'builds', 'test_runs', 'artifacts', 'release_decisions',
                'selected_paths')
    manifest = [{'name': name, 'sha256': sha(case.get(name))} for name in sections]
    case['input_binding'] = {'manifest': manifest, 'sha256': sha(manifest)}
    case['stored_historical'] = {'closed': True, 'cutoff': case.get('source_cutoff')}
    closed = verify(case)['historical_closed_as_of']
    case['stored_historical']['closed'] = closed
    probe = verify(case)
    if probe['historical_recompute']['match'] is not True:
        raise AssertionError(f'stored historical declaration mismatch in {case.get("release_id")}')
    return case


def reseal(case):
    """Re-pin the input binding after a deliberate in-memory mutation."""
    case.pop('input_binding', None)
    return _seal(case)


def _source_only(sid):
    case = base_case_a2()
    if sid == 'N02':
        g = case['gates'][1]
        g['status'] = 'WAIVED'
        g['waiver'] = {'approved_by': 'release-manager', 'approved_at': '2026-10-19T09:41:00Z'}
    elif sid == 'A101':
        case['dispositions'] = [x for x in case['dispositions'] if x['signal_id'] != 'SIG-002']
    elif sid == 'A102':
        dup = copy.deepcopy(case['dispositions'][1])
        dup['disposition_id'] = 'DISP-DUP'
        case['dispositions'].append(dup)
    elif sid == 'A103':
        case['dispositions'][1]['decision'] = 'UNRESOLVED'
        case['candidates'][1]['state'] = 'OPEN'
    elif sid == 'A104':
        case['dispositions'][1].update({'decision': 'AUTHORIZED_EXCLUDED',
                                        'actor': 'new-intern', 'authorized': False})
        case['candidates'][1]['state'] = 'EXCLUDED'
    elif sid == 'A105':
        case['raw_signals'][1]['payload']['injected_mutation'] = 'payload_changed_but_digest_kept'
    elif sid == 'A201':
        case['raw_signals'][1]['event_time'] = case['audit_time']
        case['raw_signals'][1]['ingest_time'] = case['audit_time']
    elif sid == 'A204':
        case['snapshot']['current_payload']['artifact_reference'] = 'sha256:unauthorized-rewrite'
    elif sid == 'U01':
        case['scope']['collector_attestation'].update({'complete': False,
                                                       'query_rule_hash': None})
    elif sid == 'B01':
        case['gates'][0]['status'] = 'FAIL'
    elif sid == 'B02':
        case['artifact']['deployed_sha256'] = 'sha256:changed-after-signature'
    elif sid == 'N01':
        pass
    else:
        raise ValueError(sid)
    case['scope']['collector_attestation']['inventory_sha256'] = sha(case['raw_signals'])
    return case


def build_a2(sid):
    """Return one synthetic variant of the successor-path contract cases."""
    if sid in ('N01', 'N02', 'A101', 'A102', 'A103', 'A104', 'A105', 'A201',
               'A204', 'U01', 'B01', 'B02'):
        return _seal(_source_only(sid))
    case = base_case_a2()
    if sid == 'N03':
        _add_target(case)
    elif sid == 'A202':
        _add_target(case)
        case['requirements'][0]['created_by_finding_id'] = 'F-WRONG'
        case['findings'][0]['requirement_link']['created_by_finding_id'] = 'F-WRONG'
    elif sid == 'A203':
        cov = coverage_block(exit_code=1, failures=1)
        _add_target(case, coverage=cov, gates=_gates(),
                    declared={'manifest_complete': True, 'coverage_complete': False,
                              'selected_path_valid': True, 'closed': False,
                              'test_passed': False})
        case['test_runs'][0].update({'exit_code': 1, 'failures': 1,
                                     'stdout': cov['stdout'],
                                     'stdout_sha256': cov['stdout_sha256']})
    elif sid == 'U02':
        _add_target(case)
        case['findings'][0]['source_release_id'] = None
    elif sid == 'C01':
        _add_target(case)
        case['requirements'][0]['requirement_id'] = 'REQ-F-01-r2'
        case['findings'][0]['requirement_link']['requirement_id'] = 'REQ-ARBITRARY-999'
    elif sid == 'C02':
        _add_target(case)
        case['findings'][0]['target']['episode_id'] = 'LAB-R1'
    elif sid == 'C03':
        _add_target(case, verified_at='2026-10-19T11:00:00Z')
    elif sid == 'C04':
        _add_target(case)
        case['findings'][0]['source_release_id'] = 'LAB-OTHER-RELEASE'
    elif sid == 'C05':
        intermediate = _episode('LAB-R1b', 'commit-intermediate', '2026-10-19T18:00:00Z',
                                '2026-10-19T18:00:00Z', 'sha256:' + 'c3' * 32,
                                parent=['LAB-R1'],
                                gates=[{'gate_id': 'unit', 'required': True, 'status': 'PASS',
                                        'evaluated_at': '2026-10-19T17:40:00Z'}],
                                coverage=coverage_block(),
                                population=intermediate_population(),
                                history={'closed': True})
        case['episodes'].append(intermediate)
        _add_target(case, target_id='LAB-R3', commit='commit-target-3',
                    parent=['LAB-R1b'])
        case['release_decisions'][0]['episode_id'] = 'LAB-R3'
    elif sid == 'C06':
        _add_target(case, parent=['LAB-R1', 'LAB-RX'])
    elif sid == 'C07':
        _add_target(case, declared={'manifest_complete': True, 'coverage_complete': True,
                                     'selected_path_valid': True, 'closed': True,
                                     'test_passed': False})
    elif sid == 'C08':
        cov = coverage_block(skips=1)
        _add_target(case, coverage=cov)
        case['test_runs'][0].update({'skips': 1, 'stdout': cov['stdout'],
                                     'stdout_sha256': cov['stdout_sha256']})
    elif sid == 'C09':
        _add_target(case)
        case['episodes'][1]['coverage']['stdout_sha256'] = 'sha256:not-a-digest'
        case['test_runs'][0]['stdout_sha256'] = 'sha256:not-a-digest'
    elif sid == 'C10':
        _seal(case)
        case['gates'][0]['status'] = 'FAIL'
        return case
    elif sid == 'C11':
        _add_target(case)
        _seal(case)
        case['stored_historical'] = {'closed': False, 'cutoff': CUTOFF}
        return case
    elif sid == 'C12':
        _add_target(case)
        _seal(case)
        case['declared_aggregate'] = {'machine_decision': 'CLOSED',
                                      'evidence_status': 'NOT_APPLICABLE',
                                      'obligation_count': 0}
        return case
    elif sid == 'C13':
        _add_target(case)
        case['changes'][0]['requirement_revision'] = 1
    elif sid == 'C14':
        _add_target(case, gates=[])
    elif sid == 'C15':
        _add_target(case)
        case['episodes'][1]['manifest']['payload']['sha256'] = 'sha256:' + 'd4' * 32
    elif sid == 'C16':
        _add_target(case)
        case['findings'][0]['source_release_id'] = 'LAB-OTHER-RELEASE'
        case['attributions'] = [_attribution('F-01', 'INDEPENDENT_RECORD',
                                             'LAB-OTHER-RELEASE')]
    elif sid == 'C17':
        _add_target(case)
        case['findings'][0]['source_release_id'] = 'LAB-OTHER-RELEASE'
        case['attributions'] = [_attribution('F-01', 'SELF_DECLARED',
                                             'LAB-OTHER-RELEASE')]
    elif sid == 'C18':
        case = build_a2('C05')
        episode = case['episodes'][1]
        episode['snapshot']['sha256'] = 'sha256:' + '0' * 64
        episode['manifest']['sha256'] = 'sha256:' + '0' * 64
        episode['gates'] = []
        episode['coverage'] = {}
        episode['cutoff'] = episode['released_at']
    elif sid == 'C19':
        _add_target(case)
        case['episodes'][1]['population']['dispositions'].append(
            {'disposition_id': 'TDISP-ORPHAN', 'signal_id': 'TGT-999',
             'decision': 'RESOLVED', 'decision_time': '2026-10-20T08:20:00Z',
             'actor': 'qa', 'authorized': True, 'effective': True,
             'reason': 'orphan disposition without an inventory signal'})
    elif sid == 'C20':
        _add_target(case)
        case['episodes'][1]['policy_version'] = 'P-0'
    elif sid in ('C21', 'C22'):
        first_parent = ['LAB-R1'] if sid == 'C21' else ['LAB-M2']
        second_parent = ['LAB-M1'] if sid == 'C21' else ['LAB-R1']
        first = _episode('LAB-M1', 'commit-mid-1', '2026-10-19T18:00:00Z',
                         '2026-10-19T18:00:00Z', 'sha256:' + 'd1' * 32,
                         parent=first_parent,
                         gates=[{'gate_id': 'unit', 'required': True, 'status': 'PASS',
                                 'evaluated_at': '2026-10-19T17:40:00Z'}],
                         coverage=coverage_block(),
                         population=intermediate_population(),
                         history={'closed': True})
        second = _episode('LAB-M2', 'commit-mid-2', '2026-10-19T19:00:00Z',
                          '2026-10-19T19:00:00Z', 'sha256:' + 'd2' * 32,
                          parent=second_parent,
                          gates=[{'gate_id': 'unit', 'required': True, 'status': 'PASS',
                                  'evaluated_at': '2026-10-19T18:40:00Z'}],
                          coverage=coverage_block(),
                          population=intermediate_population(),
                          history={'closed': True})
        case['episodes'].extend([first, second])
        target_parent = ['LAB-M2'] if sid == 'C21' else ['LAB-M1']
        _add_target(case, target_id='LAB-M3', commit='commit-target-4',
                    parent=target_parent)
        case['release_decisions'][0]['episode_id'] = 'LAB-M3'
    else:
        raise ValueError(sid)
    return _seal(case)


CASES = ('N01', 'N02', 'N03', 'A101', 'A102', 'A103', 'A104', 'A105', 'A201',
         'A202', 'A203', 'A204', 'U01', 'U02', 'B01', 'B02',
         'C01', 'C02', 'C03', 'C04', 'C05', 'C06', 'C07', 'C08', 'C09', 'C10',
         'C11', 'C12', 'C13', 'C14', 'C15', 'C16', 'C17', 'C18', 'C19', 'C20',
         'C21', 'C22')

# Design metadata for the successor case manifest. semantic_group names the
# contract group the case primarily exercises; rule_ids name the frozen
# contract rules; expected_h/expected_audit are the designed truth values of
# historical_closed_as_of and audit_closed_as_of.
CASE_META = {
    'N01': {'semantic_group': 'T01', 'rule_ids': 'R03;R04;R10',
            'controlled_change': 'base case: complete observation, no trigger',
            'expected_h': True, 'expected_audit': True,
            'expected_origin': 'no-trigger proof'},
    'N02': {'semantic_group': 'T01', 'rule_ids': 'R03;R04;R10',
            'controlled_change': 'second required gate is waived by an authorised waver',
            'expected_h': True, 'expected_audit': True,
            'expected_origin': 'no-trigger proof'},
    'N03': {'semantic_group': 'T01', 'rule_ids': 'R05;R06;R07;R08;R11',
            'controlled_change': 'one completed obligation with a fully typed target path',
            'expected_h': True, 'expected_audit': True,
            'expected_origin': 'legal successor'},
    'A101': {'semantic_group': 'T16', 'rule_ids': 'R02',
             'controlled_change': 'effective disposition removed for one raw signal',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'disposition binding'},
    'A102': {'semantic_group': 'T16', 'rule_ids': 'R02',
             'controlled_change': 'duplicate effective disposition added',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'disposition binding'},
    'A103': {'semantic_group': 'T16', 'rule_ids': 'R02',
             'controlled_change': 'disposition set UNRESOLVED and candidate left OPEN',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'disposition binding'},
    'A104': {'semantic_group': 'T16', 'rule_ids': 'R02',
             'controlled_change': 'exclusion performed by an unauthorised actor',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'exclusion authority'},
    'A105': {'semantic_group': 'T16', 'rule_ids': 'R02',
             'controlled_change': 'raw payload mutated while its digest is kept',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'inventory digest'},
    'A201': {'semantic_group': 'T07', 'rule_ids': 'R08',
             'controlled_change': 'signal event and ingest times moved after the source cutoff',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'event visibility'},
    'A202': {'semantic_group': 'T03', 'rule_ids': 'R05',
             'controlled_change': 'requirement creator finding id points at a foreign finding',
             'expected_h': True, 'expected_audit': False,
             'expected_origin': 'exact requirement binding'},
    'A203': {'semantic_group': 'T05', 'rule_ids': 'R11',
             'controlled_change': 'target coverage records a failed test run',
             'expected_h': True, 'expected_audit': False,
             'expected_origin': 'recomputed target evidence'},
    'A204': {'semantic_group': 'T11', 'rule_ids': 'R01;R09',
             'controlled_change': 'current snapshot payload rewritten after the freeze',
             'expected_h': True, 'expected_audit': False,
             'expected_origin': 'frozen history'},
    'U01': {'semantic_group': 'T09', 'rule_ids': 'R03',
            'controlled_change': 'collector attestation marked incomplete',
            'expected_h': False, 'expected_audit': False,
            'expected_origin': 'scope attestation'},
    'U02': {'semantic_group': 'T08', 'rule_ids': 'R03;R04',
            'controlled_change': 'finding source release attribution removed',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'attribution record'},
    'B01': {'semantic_group': 'T16', 'rule_ids': 'R02',
            'controlled_change': 'required source gate set to FAIL',
            'expected_h': False, 'expected_audit': False,
            'expected_origin': 'gate binding'},
    'B02': {'semantic_group': 'T16', 'rule_ids': 'R02',
            'controlled_change': 'deployed artifact digest changed after signing',
            'expected_h': False, 'expected_audit': False,
            'expected_origin': 'artifact binding'},
    'C01': {'semantic_group': 'T02', 'rule_ids': 'R05',
            'controlled_change': 'requirement link rewritten to an arbitrary id',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'exact requirement'},
    'C02': {'semantic_group': 'T02', 'rule_ids': 'R07',
            'controlled_change': 'target episode id set to the source episode',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'target episode'},
    'C03': {'semantic_group': 'T02', 'rule_ids': 'R08',
            'controlled_change': 'target verification time set before the finding',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'time visibility'},
    'C04': {'semantic_group': 'T02', 'rule_ids': 'R03;R04',
            'controlled_change': 'finding claims an unrelated release with no attribution record',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'attribution record'},
    'C05': {'semantic_group': 'T01', 'rule_ids': 'R05;R06;R07;R08;R10;R11',
            'controlled_change': 'legal non-adjacent successor two episodes later',
            'expected_h': True, 'expected_audit': True,
            'expected_origin': 'legal successor'},
    'C06': {'semantic_group': 'T04', 'rule_ids': 'R07',
            'controlled_change': 'target parent list includes a parallel release',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'successor relation'},
    'C07': {'semantic_group': 'T05', 'rule_ids': 'R11',
            'controlled_change': 'declared test_passed false against green raw coverage',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'declaration comparison'},
    'C08': {'semantic_group': 'T05', 'rule_ids': 'R11',
            'controlled_change': 'target coverage contains one skipped test',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'coverage recompute'},
    'C09': {'semantic_group': 'T05', 'rule_ids': 'R11',
            'controlled_change': 'coverage stdout digest is malformed',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'unit run validation'},
    'C10': {'semantic_group': 'T12', 'rule_ids': 'R02',
            'controlled_change': 'required gate flipped to FAIL after the binding seal',
            'expected_h': False, 'expected_audit': False,
            'expected_origin': 'content drift'},
    'C11': {'semantic_group': 'T11', 'rule_ids': 'R01;R09',
            'controlled_change': 'stored historical result says closed=false against recompute true',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'recompute comparison'},
    'C12': {'semantic_group': 'T10', 'rule_ids': 'R10',
            'controlled_change': 'declared aggregate claims CLOSED with zero obligations',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'aggregation'},
    'C13': {'semantic_group': 'T06', 'rule_ids': 'R06',
            'controlled_change': 'selected change carries revision 1 against accepted revision 2',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'exact revision path'},
    'C14': {'semantic_group': 'T05', 'rule_ids': 'R07',
            'controlled_change': 'target episode carries no gate evidence',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'target gates'},
    'C15': {'semantic_group': 'T05', 'rule_ids': 'R11',
            'controlled_change': 'target manifest payload digest drifts from its record',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'manifest validation'},
    'C16': {'semantic_group': 'T09', 'rule_ids': 'R03;R04',
            'controlled_change': 'self-consistent inline attribution cannot discharge the finding',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'self-attested exclusion'},
    'C17': {'semantic_group': 'T09', 'rule_ids': 'R03;R04',
            'controlled_change': 'attribution basis is self-declared only',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'attribution evidence'},
    'C18': {'semantic_group': 'T07', 'rule_ids': 'R07',
            'controlled_change': 'intermediate episode on the lineage is corrupted',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'intermediate history integrity'},
    'C19': {'semantic_group': 'T07', 'rule_ids': 'R07',
            'controlled_change': 'target population carries a disposition without a signal',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'target population reconciliation'},
    'C20': {'semantic_group': 'T05', 'rule_ids': 'R07',
            'controlled_change': 'episode policy version contradicts the policy registry',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'policy version consistency'},
    'C21': {'semantic_group': 'T01', 'rule_ids': 'R07;R08',
            'controlled_change': 'two intermediate episodes on a legal linear chain',
            'expected_h': True, 'expected_audit': True,
            'expected_origin': 'multi-step lineage'},
    'C22': {'semantic_group': 'T07', 'rule_ids': 'R07;R08',
            'controlled_change': 'inverted parent chain (successor edges run backwards '
                                 'in time)',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'lineage direction'},
}

CONTROLLED_CASES = CASES[:16]

# Design expectations: (machine_decision, evidence_status, primary_codes).
EXPECTED = {
    'N01': ('CLOSED', 'NOT_APPLICABLE', []),
    'N02': ('CLOSED', 'NOT_APPLICABLE', []),
    'N03': ('CLOSED', 'COMPLETED', []),
    'A101': ('OPEN', 'OPEN', ['A1_EFFECTIVE_DISPOSITION_COUNT']),
    'A102': ('OPEN', 'OPEN', ['A1_EFFECTIVE_DISPOSITION_COUNT']),
    'A103': ('OPEN', 'OPEN', ['A1_UNRESOLVED_SIGNAL', 'A1_CANDIDATE_UNRESOLVED']),
    'A104': ('OPEN', 'OPEN', ['A1_UNAUTHORIZED_EXCLUSION']),
    'A105': ('OPEN', 'OPEN', ['A1_SIGNAL_DIGEST_INVALID']),
    'A201': ('OPEN', 'OPEN', ['A1_LATE_SIGNAL']),
    'A202': ('OPEN', 'NFI', ['A2_FINDING_REQUIREMENT_INVALID']),
    'A203': ('OPEN', 'OPEN', ['A2_TARGET_COVERAGE_INVALID']),
    'A204': ('OPEN', 'OPEN', ['A2_FROZEN_SNAPSHOT_REWRITE']),
    'U01': ('OPEN', 'NFI', ['A1_SCOPE_NOT_ATTESTED', 'A2_HISTORICAL_UNDECIDABLE']),
    'U02': ('OPEN', 'NFI', ['A2_UNRESOLVED_SOURCE_ATTRIBUTION']),
    'B01': ('OPEN', 'OPEN', ['GATE_REQUIRED_FAILED']),
    'B02': ('OPEN', 'OPEN', ['ARTIFACT_DIGEST_MISMATCH']),
    'C01': ('OPEN', 'NFI', ['A2_REQUIREMENT_NOT_FOUND']),
    'C02': ('OPEN', 'OPEN', ['A2_TARGET_SAME_AS_SOURCE']),
    'C03': ('OPEN', 'OPEN', ['A2_TARGET_VERIFICATION_PRECEDES_FINDING']),
    'C04': ('OPEN', 'NFI', ['A2_ATTRIBUTION_UNVERIFIED']),
    'C05': ('CLOSED', 'COMPLETED', []),
    'C06': ('OPEN', 'NFI', ['A2_TARGET_RELATION_UNSUPPORTED']),
    'C07': ('OPEN', 'OPEN', ['A2_TARGET_DECLARATION_MISMATCH']),
    'C08': ('OPEN', 'OPEN', ['A2_TARGET_COVERAGE_INVALID']),
    'C09': ('OPEN', 'OPEN', ['A2_TARGET_UNIT_RUN_INVALID']),
    'C10': ('OPEN', 'OPEN', ['GATE_REQUIRED_FAILED', 'A2_INPUT_BINDING_INVALID']),
    'C11': ('OPEN', 'OPEN', ['A2_HISTORICAL_RECOMPUTE_MISMATCH']),
    'C12': ('OPEN', 'NFI', ['A2_OBLIGATION_AGGREGATION_INVALID']),
    'C13': ('OPEN', 'OPEN', ['A2_REQUIREMENT_REVISION_MISMATCH']),
    'C14': ('OPEN', 'NFI', ['A2_TARGET_GATES_MISSING']),
    'C15': ('OPEN', 'OPEN', ['A2_TARGET_MANIFEST_INVALID']),
    'C16': ('OPEN', 'NFI', ['A2_ATTRIBUTION_SELF_ATTESTED']),
    'C17': ('OPEN', 'OPEN', ['A2_UNRELATED_ATTRIBUTION_INVALID']),
    'C18': ('OPEN', 'OPEN', ['A2_INTERMEDIATE_HISTORY_INVALID']),
    'C19': ('OPEN', 'OPEN', ['A2_TARGET_POPULATION_INCONSISTENT']),
    'C20': ('OPEN', 'OPEN', ['A2_POLICY_VERSION_MISMATCH']),
    'C21': ('CLOSED', 'COMPLETED', []),
    'C22': ('OPEN', 'OPEN', ['A2_INTERMEDIATE_HISTORY_INVALID']),
}
