"""Exercise manual assessments and local CVE trend semantics in an isolated schema."""
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from ciw import auth, research_api
from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.main import app
from ciw.research_schema import research_results, research_tasks
from ciw.schema import audit_events, users
from test_intel_store import CVE, db, record


@pytest.fixture
def workbench(db, monkeypatch):
    actor = uuid4()
    first = datetime(2099, 1, 1, 16, tzinfo=UTC)
    with db.begin() as conn:
        for table in (audit_events, research_tasks, research_results):
            table.create(conn)
        conn.execute(users.insert().values(id=actor, login_key='fixture', password_hash='unused', role='analyst', active=True))
        for offset in (0, 1, 2):
            at = first + timedelta(hours=offset)
            item = record(CVE, at, Claim(CVE, 'title', f'Synthetic {offset}', '/title'),
                          Claim(CVE, 'affected_range', {'ecosystem':'composer', 'package':'test/component', 'raw_range':'<2'}, '/range'))
            ingest_batch(conn, 'cve_program', SourceBatch((item,)), now=at)
    monkeypatch.setattr(research_api, 'engine', lambda: db)
    monkeypatch.setattr(auth, 'limit', lambda *args: None)
    app.dependency_overrides[auth.session] = lambda: ({'id':actor, 'role':'analyst'}, 'fixture')
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(auth.session)


def test_assessment_replays_conflicts_and_corrections(workbench):
    client = workbench
    path = '/api/v1/research-tasks'
    key = {'Idempotency-Key':'create'}
    payload = {'cve_id': CVE, 'title':'Synthetic assessment', 'objective':'Check patch inventory'}
    created = client.post(path, json=payload, headers=key)
    assert created.status_code == 201, created.text
    assert client.post(path, json=payload, headers=key).json() == created.json()
    assert client.post(path, json={**payload, 'title':'Changed'}, headers=key).status_code == 409
    task = path + '/' + created.json()['data']['id']
    patch = {'status':'in_review'}
    assert client.patch(task, json=patch).status_code == 428
    changed = client.patch(task, json=patch, headers={'If-Match':created.headers['ETag']})
    assert changed.status_code == 200 and changed.headers['ETag'] != created.headers['ETag']
    assert client.patch(task, json=patch, headers={'If-Match':created.headers['ETag']}).status_code == 412
    results = task + '/results'
    observation = {'method_kind':'inventory','environment_summary':'Synthetic snapshot','outcome':'inconclusive',
                   'evidence_summary':'Fixture inventory incomplete', 'observed_at':'2099-01-01T00:00:00Z'}
    entry = client.post(results, json=observation, headers={'Idempotency-Key':'first'})
    assert entry.status_code == 201
    correction = {**observation, 'outcome':'confirmed', 'supersedes_id':entry.json()['data']['id']}
    fixed = client.post(results, json=correction, headers={'Idempotency-Key':'correct'})
    assert fixed.status_code == 201 and client.post(results, json=correction, headers={'Idempotency-Key':'correct'}).json() == fixed.json()
    assert client.post(results, json=correction, headers={'Idempotency-Key':'duplicate'}).status_code == 409
    assert len(client.get(results).json()['data']) == 2
    assert client.patch(task, json={'status':'closed'}, headers={'If-Match':changed.headers['ETag']}).status_code == 200
    assert client.post(results, json=observation, headers={'Idempotency-Key':'after'}).status_code == 409


def test_trends_count_distinct_cves_per_local_bucket(workbench):
    window = {'from':'2099-01-01', 'to':'2099-01-03', 'timezone':'Asia/Shanghai'}
    def points(**kwargs):
        response = workbench.get('/api/v1/trends', params={**window, **kwargs})
        assert response.status_code == 200, response.text
        return [p['count'] for p in response.json()['data']['points']]

    assert points() == [0, 1]
    assert points(metric='updated_cves', ecosystem='composer') == [0, 1]
    assert points(metric='updated_cves', timezone='UTC') == [1, 0]
    assert points(ecosystem='maven') == [0, 0]
    assert points(severity='high') == [0, 0]
    assert points(bucket='week') == [1]
    assert points(to='2099-01-02') == [0]
