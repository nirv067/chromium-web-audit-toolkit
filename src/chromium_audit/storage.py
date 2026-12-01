from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_log = logging.getLogger(__name__)


class AuditError(Exception):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def origin(url: str) -> str:
    u = urlsplit(url)
    host = (u.hostname or '').lower()
    if ':' in host:
        host = '[' + host + ']'
    port = u.port
    suffix = f':{port}' if port is not None and (u.scheme.lower(), port) not in {('http', 80), ('https', 443)} else ''
    return f"{u.scheme.lower()}://{host}{suffix}"


def clean_url(url: str) -> str:
    u = urlsplit(url)
    sensitive = re.compile(r"token|secret|password|passwd|pwd|auth|session|credential|signature|bearer|^code$|^key$|api[-_]?key|[-_]key$|jwt|email|phone|ssn", re.I)
    query = urlencode([(k, '[redacted]' if sensitive.search(k) else v) for k, v in parse_qsl(u.query)])
    fragment_keys = [k for k, _ in parse_qsl(u.fragment.rpartition('?')[2])]
    fragment = '' if sensitive.search(u.fragment) or any(sensitive.search(k) for k in fragment_keys) else u.fragment
    segments = u.path.split('/')
    redact_next = False
    safe_segments = []
    for segment in segments:
        if redact_next:
            safe_segments.append('[redacted]')
            redact_next = False
            continue
        marker = bool(re.fullmatch(r'(?:reset|verify|verification|token|invite|magic-link|password-reset|auth|session)', segment, re.I))
        if sensitive.search(segment) or re.fullmatch(r'[A-Fa-f0-9_-]{32,}', segment):
            safe_segments.append('[redacted]')
            redact_next = marker
            continue
        safe_segments.append(segment)
        redact_next = marker
    path = '/'.join(safe_segments)
    return urlunsplit((u.scheme, u.netloc.split('@')[-1], path, query, fragment))


def ensure_network_target(url: str, allow_private: bool = False) -> None:
    """Reject local/private targets unless the caller explicitly opted in."""
    parsed = urlsplit(url)
    host = (parsed.hostname or '').rstrip('.').lower()
    if not host or parsed.scheme not in {'http', 'https'}:
        raise AuditError('invalid_url', 'Use an http(s) URL with a hostname')
    local_name = (host == 'localhost' or host.endswith(('.localhost', '.local', '.internal', '.test', '.invalid')))
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        addresses = set()
        if not local_name:
            try:
                addresses = {ipaddress.ip_address(item[4][0].split('%')[0])
                             for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
            except (OSError, ValueError):
                raise AuditError('dns_unverified', 'Could not verify the target host; resolve the hostname before auditing or use a known private/local name')
    private = local_name or any(not address.is_global for address in addresses)
    if private and not allow_private:
        raise AuditError('private_network_blocked', 'Local or private-network targets require allow_private_network=true')


def atomic_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_str = tempfile.mkstemp(dir=path.parent, prefix='.tmp-')
    tmp = Path(tmp_str)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(json.dumps(obj, indent=2, ensure_ascii=False) + '\n')
        tmp.chmod(0o600)
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Store:
    def __init__(self, state: Path, output: Path):
        self.state = state.resolve()
        self.output = output.resolve()
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.output.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.state.chmod(0o700)
        self.output.chmod(0o700)
        self.config_path = self.state / 'config.json'
        try:
            self.config = json.loads(self.config_path.read_text())
        except FileNotFoundError:
            cfg = {'token': secrets.token_urlsafe(32), 'port': 9778}
            atomic_json(self.config_path, cfg)
            self.config = cfg

    def runtime_path(self, run_id: str) -> Path:
        if not re.fullmatch(r'[0-9a-f]{32}', run_id):
            raise AuditError('invalid_run', 'Invalid run ID')
        runtime_dir = self.state / 'runs'
        runtime_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        runtime_dir.chmod(0o700)
        return runtime_dir / f'{run_id}.json'

    def directory(self, run_id: str) -> Path:
        if not re.fullmatch(r'[0-9a-f]{32}', run_id):
            raise AuditError('invalid_run', 'Invalid run ID')
        return self.output / run_id

    def load(self, run_id: str) -> dict:
        path = self.runtime_path(run_id)
        if not path.exists():
            legacy = self.directory(run_id) / 'run.json'
            if not legacy.exists():
                raise AuditError('not_found', 'Run does not exist in this output directory')
            run = json.loads(legacy.read_text())
            self.save(run)
            legacy.unlink()
            return run
        return json.loads(path.read_text())

    def save(self, run: dict) -> None:
        output_dir = self.directory(run['id'])
        output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        output_dir.chmod(0o700)
        atomic_json(self.runtime_path(run['id']), run)

    def purge(self, run_id: str) -> dict:
        run = self.load(run_id)
        if self.is_active(run_id):
            raise AuditError('active_run', 'Finish the active run before purging it')
        if run.get('status') not in {'completed', 'completed_with_limitations'}:
            raise AuditError('unfinished_run', 'Only completed runs can be purged')
        for comparison_file in self.output.glob('*/comparison-*.json'):
            try:
                comparison = json.loads(comparison_file.read_text())
            except (OSError, ValueError):
                continue
            if run_id not in {comparison.get('before'), comparison.get('after')}:
                continue
            before, after = comparison.get('before', ''), comparison.get('after', '')
            if re.fullmatch(r'[0-9a-f]{32}', before) and re.fullmatch(r'[0-9a-f]{32}', after):
                for diff_file in self.directory(after).glob(f'evidence/diff_{before[:8]}_{after[:8]}_*.png'):
                    diff_file.unlink(missing_ok=True)
            comparison_file.unlink(missing_ok=True)
            comparison_file.with_suffix('.md').unlink(missing_ok=True)
        self.runtime_path(run_id).unlink(missing_ok=True)
        if self.directory(run_id).exists():
            shutil.rmtree(self.directory(run_id), ignore_errors=True)
        _log.info('run purged', extra={'run_id': run_id})
        return {'run_id': run_id, 'purged': True}

    def active_runs(self) -> set[str]:
        p = self.state / 'active.json'
        try:
            data = json.loads(p.read_text())
            ids = data.get('run_ids') or ([data['run_id']] if data.get('run_id') else [])
            return {r for r in ids if re.fullmatch(r'[0-9a-f]{32}', r)}
        except (FileNotFoundError, json.JSONDecodeError):
            return set()

    def is_active(self, run_id: str) -> bool:
        return run_id in self.active_runs()

    def add_active(self, run_id: str) -> None:
        ids = self.active_runs()
        ids.add(run_id)
        atomic_json(self.state / 'active.json', {'run_ids': sorted(ids)})

    def remove_active(self, run_id: str) -> None:
        ids = self.active_runs()
        ids.discard(run_id)
        atomic_json(self.state / 'active.json', {'run_ids': sorted(ids)})

    def active(self) -> str | None:
        ids = self.active_runs()
        return next(iter(ids), None)

    def set_active(self, run_id: str | None) -> None:
        if run_id is None:
            atomic_json(self.state / 'active.json', {'run_ids': []})
        else:
            self.add_active(run_id)

    def recent_runs(self, limit: int = 20) -> list[dict]:
        """Read a compact run index without migrating or otherwise changing saved runs."""
        if not 1 <= limit <= 1000:
            raise AuditError('invalid_limit', 'Run list limit must be between 1 and 1000')
        runtime_dir = self.state / 'runs'
        candidates = list(runtime_dir.glob('*.json')) if runtime_dir.exists() else []
        candidates += list(self.output.glob('*/run.json'))
        by_id: dict[str, dict] = {}
        active_ids = self.active_runs()
        for path in candidates:
            try:
                run = json.loads(path.read_text(encoding='utf-8'))
                run_id = run.get('id', '')
                if not re.fullmatch(r'[0-9a-f]{32}', run_id):
                    continue
                # Only accept the two layouts written by Store.save and the legacy exporter.
                if path.parent == runtime_dir and path.stem != run_id:
                    continue
                if path.name == 'run.json' and path.parent.name != run_id:
                    continue
                spec = run.get('spec', {})
                raw_url = spec.get('url', '')
                if not raw_url:
                    continue
                item = {
                    'id': run_id,
                    'created_at': str(run.get('created_at') or run.get('updated_at') or ''),
                    'status': str(run.get('status', 'unknown')),
                    'target': clean_url(raw_url),
                    'active': run_id in active_ids,
                    'pages_visited': len(run.get('visited', [])),
                    'findings_total': len(run.get('findings', [])),
                }
                # The private runtime file takes precedence if a legacy copy remains.
                if run_id not in by_id or path.parent == runtime_dir:
                    by_id[run_id] = item
            except (OSError, ValueError, TypeError):
                continue
        return sorted(by_id.values(), key=lambda item: (item['created_at'], item['id']), reverse=True)[:limit]

    def evidence(self, run: dict, kind: str, data: dict | bytes, meta: dict) -> dict:
        eid = uuid.uuid4().hex
        suffix = 'png' if isinstance(data, bytes) else 'json'
        rel = f'evidence/{eid}.{suffix}'
        path = self.directory(run['id']) / rel
        path.parent.mkdir(exist_ok=True, mode=0o700)
        path.parent.chmod(0o700)
        payload = data if isinstance(data, bytes) else (json.dumps(data, indent=2, ensure_ascii=False) + '\n').encode()
        fd, tmp_str = tempfile.mkstemp(dir=path.parent, prefix='.tmp-ev-')
        tmp = Path(tmp_str)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(payload)
            tmp.chmod(0o600)
            os.replace(tmp, path)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise
        record = {'id': eid, 'kind': kind, 'path': rel, 'sha256': sha256(payload), 'captured_at': now(), **meta}
        run['evidence'].append(record)
        return record

    def verify(self, run: dict) -> list[str]:
        errors = []
        base = self.directory(run['id']).resolve()
        for e in run['evidence']:
            p = (base / e['path']).resolve()
            if not p.is_relative_to(base) or not p.is_file() or sha256(p.read_bytes()) != e['sha256']:
                errors.append(e['id'])
        return errors

    def history(self, target_origin: str, last_n: int = 10) -> dict:
        """Scan outputs directory for previous run records matching target_origin and compute historical quality trends."""
        if not 1 <= last_n <= 1000:
            raise AuditError('invalid_limit', 'History limit must be between 1 and 1000')
        matched_runs = []
        seen_ids: set[str] = set()
        clean_target = origin(target_origin) if '://' in target_origin else target_origin.lower()
        if self.output.exists():
            runtime_files = list((self.state / 'runs').glob('*.json')) if (self.state / 'runs').exists() else []
            legacy_files = list(self.output.glob('*/run.json')) if self.output.exists() else []
            for child in runtime_files + legacy_files:
                if child.is_file():
                    try:
                        r = json.loads(child.read_text())
                        # Read-only: never migrate here. Runtime copies are listed first and win over legacy ones.
                        if r.get('id') in seen_ids:
                            continue
                        seen_ids.add(r.get('id'))
                        r_origin = r.get('origin', '')
                        if r_origin == clean_target or origin(r.get('spec', {}).get('url', '')) == clean_target:
                            matched_runs.append(r)
                    except Exception:
                        continue

        matched_runs.sort(key=lambda r: str(r.get('created_at') or ''))
        matched_runs = matched_runs[-last_n:]

        history_items = []
        for r in matched_runs:
            checks = r.get('checks', [])
            total_checks = len(checks)
            passed_checks = sum(1 for c in checks if c.get('status') == 'passed')
            failed_checks = sum(1 for c in checks if c.get('status') == 'failed')
            pass_rate = round(passed_checks / total_checks * 100, 1) if total_checks else 0.0

            findings = r.get('findings', [])
            sev_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
            for f in findings:
                sev = f.get('severity', 'info')
                if sev in sev_counts:
                    sev_counts[sev] += 1

            # Extract CWV if performance evidence exists
            cwv = None
            perf_ev = next((e for e in r.get('evidence', []) if e.get('kind') == 'performance'), None)
            if perf_ev:
                try:
                    perf_path = self.directory(r['id']) / perf_ev['path']
                    if perf_path.exists():
                        perf_data = json.loads(perf_path.read_text())
                        cwv = {k: perf_data.get(k) for k in ['lcp_ms', 'cls', 'fcp_ms', 'ttfb_ms']}
                except Exception:
                    pass

            history_items.append({
                'run_id': r['id'],
                'created_at': r.get('created_at'),
                'status': r.get('status'),
                'pages_visited': len(r.get('visited', [])),
                'checks_total': total_checks,
                'checks_passed': passed_checks,
                'checks_failed': failed_checks,
                'pass_rate': pass_rate,
                'findings_total': len(findings),
                'findings_by_severity': sev_counts,
                'cwv': cwv,
            })

        # Calculate deltas across the historical window
        trend_summary = {
            'target_origin': clean_target,
            'runs_analyzed': len(history_items),
            'history': history_items,
            'pass_rate_delta': 0.0,
            'findings_count_delta': 0,
            'quality_direction': 'insufficient_data',
        }

        if len(history_items) >= 2:
            first = history_items[0]
            last = history_items[-1]
            p_delta = round(last['pass_rate'] - first['pass_rate'], 1)
            f_delta = last['findings_total'] - first['findings_total']
            trend_summary['pass_rate_delta'] = p_delta
            trend_summary['findings_count_delta'] = f_delta

            if p_delta > 0 and f_delta <= 0:
                trend_summary['quality_direction'] = 'improving'
            elif p_delta < 0 or f_delta > 0:
                trend_summary['quality_direction'] = 'degrading'
            else:
                trend_summary['quality_direction'] = 'stable'

        return trend_summary
