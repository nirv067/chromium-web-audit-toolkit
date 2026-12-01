from __future__ import annotations

import argparse
import errno
import json
import logging
import os
import time
from pathlib import Path

from .bridge import BridgeClient, make_server
from .browser import Browser
from .engine import Engine
from .install import get_chromium_audit_command
from .logging_setup import configure_logging
from .models import AuditSpec
from .server import create_server
from .storage import AuditError, Store, clean_url, ensure_network_target

_log = logging.getLogger(__name__)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Local Chromium browser audits and evidence-led Data-Information-Analysis reports')
    parser.add_argument('--state-dir', type=Path, default=Path(os.environ.get('CHROMIUM_AUDIT_STATE_DIR', 'work/chromium-audit-state')))
    parser.add_argument('--output-dir', type=Path, default=Path(os.environ.get('CHROMIUM_AUDIT_OUTPUT_DIR', 'outputs/audits')))
    parser.add_argument('--log-level', choices=['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'], type=str.upper,
                        help='Log level on stderr (default: env CHROMIUM_AUDIT_LOG_LEVEL or WARNING)')
    parser.add_argument('--log-format', choices=['text', 'json'],
                        help='Log format on stderr (default: env CHROMIUM_AUDIT_LOG_FORMAT or text)')
    sub = parser.add_subparsers(dest='command', required=True)
    for command in ['setup', 'bridge', 'serve']:
        sub.add_parser(command)
    doctor = sub.add_parser('doctor', help='Check local bridge and browser readiness')
    doctor.add_argument('--format', choices=['json', 'text'], default='json', help='Use readable status and next steps (default: json)')
    quickstart = sub.add_parser('quickstart', help='Create a safe starter audit plan without opening a browser')
    quickstart.add_argument('url', help='HTTP(S) URL to audit; private-network access stays off by default')
    quickstart.add_argument('--preset', choices=['overview', 'accessibility'], default='overview',
                            help='Choose a no-interaction starting plan (default: overview)')
    quickstart.add_argument('--allow-private-network', action='store_true',
                             help='Explicitly allow a trusted localhost or private-network target')
    quickstart.add_argument('--output', type=Path, default=Path('chromium-audit-spec.json'),
                             help='Where to save the audit plan (default: chromium-audit-spec.json)')
    quickstart.add_argument('--force', action='store_true', help='Replace the output file if it already exists')
    preview = sub.add_parser('preview', help='Review an audit plan without connecting to the browser')
    preview.add_argument('spec', type=Path, help='JSON audit specification to preview')
    pages = sub.add_parser('pages', help='List tabs for one audit run or URL')
    pages.add_argument('--run-id')
    pages.add_argument('--url')
    pages.add_argument('--allow-private-network', action='store_true')
    inst = sub.add_parser('install', help='Configure Chromium Web Audit in supported agent clients')
    inst.add_argument('--target', choices=['all', 'antigravity', 'claude', 'cursor', 'windsurf', 'codex'], default='all')
    audit = sub.add_parser('audit', help='Discover bounded same-origin pages and scan viewports')
    audit.add_argument('url')
    audit.add_argument('--pages', type=int, default=5, help='Maximum number of pages to audit (default: 5, max: 500)')
    audit.add_argument('--all', dest='all_pages', action='store_true', help='Audit all reachable pages and sitemap (up to 500 pages)')
    audit.add_argument('--allow-private-network', action='store_true', help='Allow an explicitly trusted localhost/private target')
    run = sub.add_parser('run', help='Run a JSON audit specification including journeys')
    run.add_argument('spec', type=Path)
    status = sub.add_parser('status')
    status.add_argument('run_id')
    status.add_argument('--resume', action='store_true')
    status.add_argument('--watch', action='store_true', help='Refresh human-readable progress until the run stops')
    status.add_argument('--interval', type=float, default=2.5, help='Seconds between refreshes with --watch (default: 2.5)')
    runs = sub.add_parser('runs', help='List recent local audit runs')
    runs.add_argument('--limit', type=int, default=20, help='Maximum runs to show (default: 20, max: 1000)')
    finish = sub.add_parser('finish')
    finish.add_argument('run_id')
    finish.add_argument('--skip-cleanup', action='store_true')
    exp = sub.add_parser('export')
    exp.add_argument('run_id')
    purge = sub.add_parser('purge', help='Permanently remove one completed audit and its evidence')
    purge.add_argument('run_id')
    comp = sub.add_parser('compare')
    comp.add_argument('before')
    comp.add_argument('after')
    args = parser.parse_args(argv)
    configure_logging(args.log_level, args.log_format == 'json')
    args.state_dir = args.state_dir.expanduser()
    args.output_dir = args.output_dir.expanduser()
    result = None
    try:
        if args.command not in {'quickstart', 'preview', 'install'}:
            # Offline commands must not create state directories or fail on an unreadable store.
            store = Store(args.state_dir, args.output_dir)
            bridge = BridgeClient(store.config['token'], store.config['port'])
            engine = Engine(store, Browser(bridge))
        match args.command:
            case 'setup':
                project = Path(__file__).resolve().parents[2]
                extension = project / 'extension'
                if not extension.is_dir():
                    extension = Path(__file__).resolve().parent / 'extension'
                result = {'extension_directory': str(extension),
                          'bridge_url': f"http://127.0.0.1:{store.config['port']}",
                          'pairing': 'automatic',
                          'steps': ['Load the extension directory in your Chromium browser at chrome://extensions (Developer mode, Load unpacked).',
                                    'Start the registered MCP server or chromium-audit bridge.',
                                    'The extension pairs and reconnects automatically when the local bridge is available.',
                                    'Run chromium-audit doctor, then audit a public web app.'],
                          'mcp_server': get_chromium_audit_command(project, store.state, store.output)}
                result['extension_directory'] = str(extension)
            case 'install':
                from .install import (
                    install_all,
                    install_antigravity,
                    install_claude,
                    install_cursor,
                    install_windsurf,
                    install_codex,
                )
                project = Path(__file__).resolve().parents[2]
                if args.target == 'all':
                    result = install_all(project, args.state_dir, args.output_dir)
                elif args.target == 'antigravity':
                    result = install_antigravity(project, args.state_dir, args.output_dir)
                elif args.target == 'claude':
                    result = install_claude(project, args.state_dir, args.output_dir)
                elif args.target == 'cursor':
                    result = install_cursor(project, args.state_dir, args.output_dir)
                elif args.target == 'windsurf':
                    result = install_windsurf(project, args.state_dir, args.output_dir)
                elif args.target == 'codex':
                    result = install_codex(project, args.state_dir, args.output_dir)
            case 'bridge':
                port = store.config['port']
                try:
                    server = make_server(store.config['token'], port)
                except OSError as e:
                    if e.errno != errno.EADDRINUSE:
                        raise
                    raise AuditError('port_conflict', f'Port {port} is already in use, usually by another chromium-audit '
                                     'bridge or MCP server. Stop it, or let that server act as the bridge.') from e
                print('Chromium audit bridge listening on loopback; pairing token is stored locally.', flush=True)
                server.serve_forever()
            case 'serve':
                bridge.ensure()
                create_server(engine).run(transport='stdio', show_banner=False)
            case 'doctor':
                try:
                    health = bridge.request('/health')
                    result = {'ready': health.get('extension_connected', False), 'bridge': health,
                              'browser_connected': health.get('extension_connected', False), 'active_run': store.active(),
                              'output_directory': str(store.output)}
                except AuditError as e:
                    result = {'ready': False, 'code': e.code, 'message': str(e),
                              'next_step': 'Run chromium-audit bridge or start the MCP server, then load and pair the extension.'}
            case 'quickstart':
                result = create_quickstart(args.url, args.preset, args.output, args.force,
                                           args.allow_private_network)
            case 'preview':
                spec = AuditSpec.model_validate_json(args.spec.read_text(encoding='utf-8'))
                result = preview_spec(spec, args.spec)
            case 'pages':
                result = engine.pages(args.run_id, args.url, args.allow_private_network)
            case 'audit':
                bridge.ensure()
                from .models import Limits
                page_budget = 500 if getattr(args, 'all_pages', False) else getattr(args, 'pages', 5)
                result = engine.discover(AuditSpec(url=args.url, limits=Limits(pages=page_budget),
                                                   allow_private_network=args.allow_private_network))
            case 'run':
                bridge.ensure()
                result = engine.discover(AuditSpec.model_validate_json(args.spec.read_text(encoding='utf-8')))
            case 'status':
                if args.watch and (args.interval < 0.25 or args.interval > 60):
                    raise ValueError('--interval must be between 0.25 and 60 seconds')
                result = engine.status(args.run_id, args.resume)
                if args.watch:
                    watch_status(engine, args.run_id, result, args.interval)
                    return 0
            case 'runs':
                if not 1 <= args.limit <= 1000:
                    raise ValueError('--limit must be between 1 and 1000')
                result = store.recent_runs(args.limit)
            case 'finish':
                result = engine.finish(args.run_id, not args.skip_cleanup)
            case 'export':
                result = engine.export(args.run_id)
            case 'purge':
                result = engine.purge(args.run_id)
            case 'compare':
                result = engine.compare(args.before, args.after)
        if result is not None:
            if args.command == 'doctor' and args.format == 'text':
                print(format_doctor(result))
            elif args.command in {'quickstart', 'preview'}:
                print(result['message'])
            elif args.command == 'status' and args.watch:
                print(format_status(result))
            elif args.command == 'runs':
                print(format_runs(result))
            else:
                print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if args.command != 'doctor' or result.get('ready') else 1
    except KeyboardInterrupt:
        return 130
    except (AuditError, ValueError, OSError) as e:
        _log.warning('command failed', extra={'command': args.command, 'code': getattr(e, 'code', 'invalid_input')})
        print(json.dumps({'error': True, 'code': getattr(e, 'code', 'invalid_input'), 'message': str(e)}))
        return 1
    except Exception as e:
        _log.exception('unexpected error', extra={'command': args.command})
        print(json.dumps({'error': True, 'code': 'internal_error', 'message': f'Unexpected {type(e).__name__}; inspect the saved run before retrying. No action was replayed.'}))
        return 1


def format_doctor(result: dict) -> str:
    """Render bridge diagnostics as a short checklist for people."""
    bridge = result.get('bridge')
    if result.get('ready'):
        lines = [
            'Chromium Web Audit is ready.',
            'Local bridge: running',
            'Browser extension: connected',
            '',
            'Next: start an audit with your MCP client or run:',
            '  chromium-audit audit https://your-site.example',
        ]
    elif bridge and bridge.get('ok'):
        lines = [
            'The local bridge is running, but the browser extension is not connected yet.',
            'Next steps:',
            '  1. Open chrome://extensions and make sure Chromium Web Audit Bridge is enabled.',
            '  2. Open the extension options page and choose “Retry connection”.',
            '  3. Run this check again: chromium-audit doctor --format text',
        ]
    else:
        lines = [
            'The local audit connection is not ready.',
            f"Details: {result.get('message', 'The local bridge did not respond.')}",
            'Next steps:',
            '  1. Start your MCP server or run: chromium-audit bridge',
            '  2. Make sure the unpacked browser extension is enabled in chrome://extensions.',
            '  3. Run this check again: chromium-audit doctor --format text',
        ]
    if result.get('active_run'):
        lines.extend(['', f"Active audit: {result['active_run']}"])
    if result.get('output_directory'):
        lines.extend(['', f"Reports folder: {result['output_directory']}"])
    return '\n'.join(lines)


def _status_signature(result: dict) -> str:
    """Ignore unchanged polls so watch mode stays readable in a terminal or log."""
    return json.dumps({key: result.get(key) for key in (
        'status', 'steps', 'visited', 'evidence_count', 'finding_count',
        'progress', 'blocker', 'next_action')}, sort_keys=True, ensure_ascii=False)


def watch_status(engine: Engine, run_id: str, current: dict, interval: float) -> None:
    """Poll saved status only; never resumes or replays browser actions."""
    last_signature = None
    try:
        while True:
            signature = _status_signature(current)
            if signature != last_signature:
                if last_signature is not None:
                    print('', flush=True)
                print(format_status(current), flush=True)
                last_signature = signature
            if current.get('status') != 'running':
                return
            time.sleep(interval)
            current = engine.status(run_id)
    except KeyboardInterrupt:
        print('\nStopped watching; the audit keeps running.', flush=True)
        raise


def format_status(result: dict) -> str:
    progress = result.get('progress', {})
    pages = progress.get('pages', {})
    interactions = progress.get('interactions', {})
    checks = progress.get('checks', {})
    active_time = progress.get('active_time_seconds', 0)
    time_limit = progress.get('active_time_limit_seconds', 0)
    lines = [
        f"Audit {result.get('id', 'unknown')}: {result.get('status', 'unknown')}",
        f"Pages: {pages.get('visited', len(result.get('visited', [])))}/{pages.get('limit', '?')} · "
        f"Interactions: {interactions.get('completed', result.get('steps', 0))}/{interactions.get('limit', '?')}",
        f"Checks: {checks.get('passed', 0)} passed, {checks.get('failed', 0)} failed, "
        f"{checks.get('blocked', 0)} blocked, {checks.get('not_run', 0)} not run",
        f"Evidence: {progress.get('evidence_count', result.get('evidence_count', 0))} · "
        f"Findings: {progress.get('findings_count', result.get('finding_count', 0))} · "
        f"Active time: {active_time:g}/{time_limit:g}s",
    ]
    journeys = progress.get('journeys', [])
    for journey in journeys:
        steps = journey.get('steps', {})
        cleanup = journey.get('cleanup', {})
        lines.append(f"Journey {journey.get('title', journey.get('id', ''))}: "
                     f"{steps.get('completed', 0)}/{steps.get('total', 0)} steps, "
                     f"{cleanup.get('completed', 0)}/{cleanup.get('total', 0)} cleanup")
    blocker = result.get('blocker')
    if blocker:
        lines.extend(['', f"Blocked: {blocker.get('message', 'Inspect the current page before continuing.')}"])
    next_action = result.get('next_action', {})
    if next_action.get('message'):
        lines.extend(['', f"Next: {next_action['message']}"])
    if result.get('status') == 'running':
        lines.append('Watching for saved progress updates. Press Ctrl+C to stop watching; the audit keeps running.')
    return '\n'.join(lines)


def format_runs(runs: list[dict]) -> str:
    if not runs:
        return 'No saved audit runs yet. Start one with `chromium-audit run <spec.json>`.'
    lines = ['Recent audit runs (newest first):']
    for run in runs:
        active = ' · active' if run.get('active') else ''
        lines.append(f"- {run['id']} · {run['status']}{active} · {run['created_at']} · "
                     f"{run['target']} · {run['pages_visited']} pages · {run['findings_total']} findings")
    lines.append('Use `chromium-audit status RUN_ID` to inspect a run.')
    return '\n'.join(lines)


def create_quickstart(url: str, preset: str, output: Path, force: bool,
                      allow_private_network: bool = False) -> dict:
    """Write a safe starter specification; do not start a browser session."""
    goals = {
        'overview': [
            'Review the site structure and visible pages at the declared screen sizes.',
            'Run automated accessibility checks and gather browser diagnostics for discovered pages.',
        ],
        'accessibility': [
            'Review the public site for automated WCAG 2.2 A/AA accessibility findings.',
            'Inspect representative pages at desktop, tablet, and mobile-sized viewports.',
        ],
    }
    spec = AuditSpec(url=url, goals=goals[preset], account_role='public visitor',
                     allow_private_network=allow_private_network)
    ensure_network_target(spec.url, allow_private=spec.allow_private_network)
    if output.exists() and not force:
        raise FileExistsError(f'{output} already exists; choose another --output path or pass --force to replace it')
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(spec.model_dump(mode='json', exclude_none=True), indent=2) + '\n', encoding='utf-8')
    return {
        'path': str(output),
        'message': (
            f'Created a {preset} audit plan for {clean_url(spec.url)}. No browser was opened and no page was changed.\n\n'
            f'Next, review it with:\n  chromium-audit preview {output}\n\n'
            f'When the plan looks right, run it with:\n  chromium-audit run {output}'
        ),
    }


def preview_spec(spec: AuditSpec, path: Path) -> dict:
    """Describe an audit plan for a person without performing browser actions."""
    viewports = ', '.join(f'{width}×{height}' for width, height in spec.viewports)
    lines = [
        'Audit plan preview',
        f'Target: {clean_url(spec.url)}',
        f'Account role: {spec.account_role}',
        f'Authentication expected: {"yes (you will sign in manually in the browser)" if spec.requires_authentication else "no"}',
        f'Page limit: {spec.limits.pages}',
        f'Screen sizes: {viewports}',
        f'Network profile: {spec.network_profile}',
        f'Private-network access: {"enabled by request" if spec.allow_private_network else "off"}',
        '',
        'Page discovery and capture do not fill forms or submit data.',
    ]
    if spec.goals:
        lines.extend(['', 'Goals:'])
        lines.extend(f'  - {goal}' for goal in spec.goals)
    if spec.journeys:
        lines.extend(['', f'Journey plans ({len(spec.journeys)}):'])
        for journey in spec.journeys:
            mutating_reasons = _journey_mutation_reasons(journey)
            lines.append(f'- {journey.title} [{journey.id}]')
            lines.append(f'  Data changes: {"possible" if mutating_reasons else "not flagged"}')
            if mutating_reasons:
                lines.append(f'  Why it is flagged: {", ".join(mutating_reasons)}')
            lines.append('  Steps:')
            for index, action in enumerate(journey.steps, 1):
                lines.append(f'    {index}. {_describe_action(action)}')
            if journey.assertions:
                lines.append('  Checks:')
                for assertion in journey.assertions:
                    lines.append(f'    - {assertion.kind}: {assertion.expected}')
            if journey.cleanup:
                lines.append('  Cleanup steps:')
                for index, action in enumerate(journey.cleanup, 1):
                    lines.append(f'    {index}. {_describe_action(action)}')
            else:
                lines.append('  Cleanup: none declared')
            if mutating_reasons and journey.cleanup:
                lines.append('  Review the cleanup steps and test account before running this journey.')
    else:
        lines.extend(['', 'Journeys: none. This plan only discovers pages and captures/checks them.'])
    lines.extend([
        '',
        'This preview is read-only; it does not connect to Chromium or execute a journey.',
        f'Run only after reviewing the plan: chromium-audit run {path}',
    ])
    return {'path': str(path), 'message': '\n'.join(lines)}


def _describe_action(action) -> str:
    raw_target = clean_url(action.target) if action.action == 'navigate' and action.target else action.target
    target = f' on {raw_target}' if raw_target else ''
    if action.action == 'fill':
        value = ' (text value hidden)'
    else:
        value = f' ({action.value})' if action.value else ''
    return f'{action.action}{target}{value}'


def _journey_mutation_reasons(journey) -> list[str]:
    reasons = []
    if journey.changes_application_data:
        reasons.append('journey is marked as changing application data')
    for action in journey.steps:
        if action.action == 'fill':
            reasons.append('fills a form or editable field')
            break
    for action in journey.steps:
        if action.action == 'press_key' and action.value.lower() in {'enter', 'return'}:
            reasons.append('presses Enter, which may submit a form')
            break
    risky_terms = ('submit', 'save', 'delete', 'remove', 'purchase', 'checkout', 'confirm', 'send', 'create', 'update', 'subscribe', 'register')
    if any(any(term in action.target.lower() for term in risky_terms) for action in journey.steps):
        reasons.append('targets a control that appears to change data')
    return reasons


if __name__ == '__main__':
    raise SystemExit(main())
