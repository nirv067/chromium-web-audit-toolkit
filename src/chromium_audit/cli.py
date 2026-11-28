from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .bridge import BridgeClient, make_server
from .browser import Browser
from .engine import Engine
from .models import AuditSpec
from .server import create_server
from .storage import AuditError, Store


def main(argv=None):
    parser = argparse.ArgumentParser(description='Local Chromium browser audits and evidence-led Data-Information-Analysis reports')
    parser.add_argument('--state-dir', type=Path, default=Path(os.environ.get('CHROMIUM_AUDIT_STATE_DIR', 'work/chromium-audit-state')))
    parser.add_argument('--output-dir', type=Path, default=Path(os.environ.get('CHROMIUM_AUDIT_OUTPUT_DIR', 'outputs/audits')))
    sub = parser.add_subparsers(dest='command', required=True)
    for command in ['setup', 'bridge', 'serve']:
        sub.add_parser(command)
    doctor = sub.add_parser('doctor', help='Check local bridge and browser readiness')
    doctor.add_argument('--format', choices=['json', 'text'], default='json', help='Use readable status and next steps (default: json)')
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
    store = Store(args.state_dir, args.output_dir)
    bridge = BridgeClient(store.config['token'], store.config['port'])
    engine = Engine(store, Browser(bridge))
    result = None
    try:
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
                          'mcp_server': {'command': str(Path(os.sys.executable).parent / 'chromium-audit'),
                                         'args': ['--state-dir', str(store.state), '--output-dir', str(store.output), 'serve']}}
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
                print('Chromium audit bridge listening on loopback; pairing token is stored locally.', flush=True)
                make_server(store.config['token'], store.config['port']).serve_forever()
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
                result = engine.discover(AuditSpec.model_validate_json(args.spec.read_text()))
            case 'status':
                result = engine.status(args.run_id, args.resume)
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
            else:
                print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if args.command != 'doctor' or result.get('ready') else 1
    except KeyboardInterrupt:
        return 130
    except (AuditError, ValueError, OSError) as e:
        print(json.dumps({'error': True, 'code': getattr(e, 'code', 'invalid_input'), 'message': str(e)}))
        return 1
    except Exception as e:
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
            '  uv run chromium-audit audit https://your-site.example',
        ]
    elif bridge and bridge.get('ok'):
        lines = [
            'The local bridge is running, but the browser extension is not connected yet.',
            'Next steps:',
            '  1. Open chrome://extensions and make sure Chromium Web Audit Bridge is enabled.',
            '  2. Open the extension options page and choose “Retry connection”.',
            '  3. Run this check again: uv run chromium-audit doctor --format text',
        ]
    else:
        lines = [
            'The local audit connection is not ready.',
            f"Details: {result.get('message', 'The local bridge did not respond.')}",
            'Next steps:',
            '  1. Start your MCP server or run: uv run chromium-audit bridge',
            '  2. Make sure the unpacked browser extension is enabled in chrome://extensions.',
            '  3. Run this check again: uv run chromium-audit doctor --format text',
        ]
    if result.get('active_run'):
        lines.extend(['', f"Active audit: {result['active_run']}"])
    if result.get('output_directory'):
        lines.extend(['', f"Reports folder: {result['output_directory']}"])
    return '\n'.join(lines)


if __name__ == '__main__':
    raise SystemExit(main())
