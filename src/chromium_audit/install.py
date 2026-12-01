from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any, Dict


MCP_SERVER_NAME = "chromium-audit"
LEGACY_MCP_SERVER_NAME = "dia-audit"  # Remove this migration alias after the next major release.


def get_chromium_audit_command(project_dir: Path, state_dir: Path, output_dir: Path) -> dict[str, Any]:
    if os.name == 'nt':
        venv_bin = project_dir / '.venv' / 'Scripts' / 'chromium-audit.exe'
    else:
        venv_bin = project_dir / '.venv' / 'bin' / 'chromium-audit'
    args = [
        '--state-dir',
        str(state_dir.resolve()),
        '--output-dir',
        str(output_dir.resolve()),
        'serve',
    ]
    if venv_bin.exists():
        return {
            'command': str(venv_bin.resolve()),
            'args': args,
        }
    if (project_dir / 'pyproject.toml').is_file():
        return {
            'command': 'uv',
            'args': ['--directory', str(project_dir.resolve()), 'run', 'chromium-audit'] + args,
        }
    # Installed package (pip, uv tool): register the interpreter environment that is running now.
    script = Path(sys.executable).parent / ('chromium-audit.exe' if os.name == 'nt' else 'chromium-audit')
    if script.is_file():
        return {'command': str(script), 'args': args}
    return {'command': sys.executable, 'args': ['-m', 'chromium_audit.cli'] + args}


def skill_source(project_dir: Path) -> Path:
    checkout = project_dir / 'skills' / 'chromium-web-audit' / 'SKILL.md'
    if checkout.is_file():
        return checkout
    return Path(__file__).resolve().parent / 'skills' / 'chromium-web-audit' / 'SKILL.md'


def update_json_file(file_path: Path, update_fn) -> bool:
    data: Dict[str, Any] = {}
    if file_path.exists():
        text = file_path.read_text(encoding='utf-8')
        if text.strip():
            try:
                data = json.loads(text)
            except json.JSONDecodeError as e:
                raise json.JSONDecodeError(f'{file_path} is not valid JSON ({e.msg}); fix or remove it, then retry. '
                                           'Nothing was changed', e.doc, e.pos) from e
        if not isinstance(data, dict):
            raise ValueError(f'{file_path} must contain a JSON object; fix it, then retry. Nothing was changed.')
    file_path.parent.mkdir(parents=True, exist_ok=True)
    updated_data = update_fn(data)
    _atomic_write(file_path, json.dumps(updated_data, indent=2, ensure_ascii=False) + '\n')
    return True


def _mcp_servers(data: Dict[str, Any]) -> Dict[str, Any]:
    servers = data.setdefault('mcpServers', {})
    if not isinstance(servers, dict):
        raise ValueError('"mcpServers" in the client config must be a JSON object; fix it, then retry. Nothing was changed.')
    return servers


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    fd, temp_name = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp_name, mode)
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def _atomic_copy(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f'.{destination.name}.', dir=destination.parent)
    os.close(fd)
    try:
        shutil.copyfile(source, temp_name)
        shutil.copystat(source, temp_name)
        os.replace(temp_name, destination)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def update_codex_toml(file_path: Path, section: str) -> None:
    """Replace one Codex MCP server table while preserving all other TOML text."""
    existing = file_path.read_text(encoding='utf-8') if file_path.exists() else ''
    tomllib.loads(existing)
    lines = existing.splitlines()
    names = "|".join(re.escape(name) for name in (MCP_SERVER_NAME, LEGACY_MCP_SERVER_NAME))
    header = re.compile(r'^\s*\[\s*mcp_servers\s*\.\s*(?:"(?:' + names + r')"|(?:' + names + r'))\s*\]\s*(?:#.*)?$')
    starts = [i for i, line in enumerate(lines) if header.match(line)]
    for start in reversed(starts):
        end = start + 1
        while end < len(lines) and not re.match(r'^\s*\[', lines[end]):
            end += 1
        del lines[start:end]
    rendered = '\n'.join(lines).rstrip()
    updated = (rendered + '\n\n' if rendered else '') + section.rstrip() + '\n'
    tomllib.loads(updated)
    _atomic_write(file_path, updated)


def install_antigravity(project_dir: Path, state_dir: Path, output_dir: Path) -> dict[str, Any]:
    home = Path.home()
    config_dir = home / '.gemini' / 'config'
    mcp_file = config_dir / 'mcp_config.json'
    skills_dir = config_dir / 'skills' / 'chromium-web-audit'
    
    # 1. Update MCP config
    cmd_info = get_chromium_audit_command(project_dir, state_dir, output_dir)
    def update_mcp(data):
        servers = _mcp_servers(data)
        servers.pop(LEGACY_MCP_SERVER_NAME, None)
        servers[MCP_SERVER_NAME] = cmd_info
        return data

    mcp_updated = update_json_file(mcp_file, update_mcp)

    # 2. Copy/symlink skill
    skill_src = skill_source(project_dir)
    skill_installed = False
    if skill_src.exists():
        skills_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(skill_src, skills_dir / 'SKILL.md')
        skill_installed = True

    return {
        'tool': 'Google Antigravity',
        'mcp_config': str(mcp_file),
        'mcp_installed': mcp_updated,
        'skill_file': str(skills_dir / 'SKILL.md') if skill_installed else None,
        'status': 'configured',
    }


def install_claude(project_dir: Path, state_dir: Path, output_dir: Path) -> dict[str, Any]:
    home = Path.home()
    if sys.platform == 'darwin':
        claude_dir = home / 'Library' / 'Application Support' / 'Claude'
    elif os.name == 'nt':
        claude_dir = Path(os.environ.get('APPDATA') or home / 'AppData' / 'Roaming') / 'Claude'
    else:
        claude_dir = Path(os.environ.get('XDG_CONFIG_HOME') or home / '.config') / 'Claude'
    claude_desktop_file = claude_dir / 'claude_desktop_config.json'
    cmd_info = get_chromium_audit_command(project_dir, state_dir, output_dir)

    def update_mcp(data):
        servers = _mcp_servers(data)
        servers.pop(LEGACY_MCP_SERVER_NAME, None)
        servers[MCP_SERVER_NAME] = cmd_info
        return data

    updated = update_json_file(claude_desktop_file, update_mcp)
    return {
        'tool': 'Claude Desktop',
        'mcp_config': str(claude_desktop_file),
        'mcp_installed': updated,
        'status': 'configured',
    }


def install_cursor(project_dir: Path, state_dir: Path, output_dir: Path) -> dict[str, Any]:
    home = Path.home()
    cursor_mcp = home / '.cursor' / 'mcp.json'
    cmd_info = get_chromium_audit_command(project_dir, state_dir, output_dir)

    def update_mcp(data):
        servers = _mcp_servers(data)
        servers.pop(LEGACY_MCP_SERVER_NAME, None)
        servers[MCP_SERVER_NAME] = cmd_info
        return data

    updated = update_json_file(cursor_mcp, update_mcp)

    # Copy rules to ~/.cursor/rules/chromium-web-audit.mdc if rules directory exists
    rule_dir = home / '.cursor' / 'rules'
    skill_src = skill_source(project_dir)
    rule_file = rule_dir / 'chromium-web-audit.mdc'
    rule_installed = False
    if skill_src.exists():
        rule_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(skill_src, rule_file)
        rule_installed = True

    return {
        'tool': 'Cursor',
        'mcp_config': str(cursor_mcp),
        'mcp_installed': updated,
        'rule_file': str(rule_file) if rule_installed else None,
        'status': 'configured',
    }


def install_windsurf(project_dir: Path, state_dir: Path, output_dir: Path) -> dict[str, Any]:
    home = Path.home()
    windsurf_mcp = home / '.codeium' / 'windsurf' / 'mcp_config.json'
    cmd_info = get_chromium_audit_command(project_dir, state_dir, output_dir)

    def update_mcp(data):
        servers = _mcp_servers(data)
        servers.pop(LEGACY_MCP_SERVER_NAME, None)
        servers[MCP_SERVER_NAME] = cmd_info
        return data

    updated = update_json_file(windsurf_mcp, update_mcp)
    return {
        'tool': 'Windsurf',
        'mcp_config': str(windsurf_mcp),
        'mcp_installed': updated,
        'status': 'configured',
    }


def install_codex(project_dir: Path, state_dir: Path, output_dir: Path) -> dict[str, Any]:
    home = Path.home()
    skill_src = skill_source(project_dir)
    if not skill_src.is_file():
        raise FileNotFoundError(f'Packaged chromium-web-audit skill not found: {skill_src}')
    config_file = home / '.codex' / 'config.toml'
    command = get_chromium_audit_command(project_dir, state_dir, output_dir)
    args = ', '.join(json.dumps(arg) for arg in command['args'])
    section = (
        '[mcp_servers.chromium-audit]\n'
        f'command = {json.dumps(command["command"])}\n'
        f'args = [{args}]\n'
        'startup_timeout_sec = 30\n'
        'tool_timeout_sec = 90\n'
    )
    update_codex_toml(config_file, section)
    skill_file = home / '.agents' / 'skills' / 'chromium-web-audit' / 'SKILL.md'
    _atomic_copy(skill_src, skill_file)
    return {'tool': 'Codex', 'mcp_config': str(config_file), 'mcp_installed': True,
            'skill_file': str(skill_file), 'status': 'configured'}


def install_all(project_dir: Path, state_dir: Path, output_dir: Path) -> list[dict[str, Any]]:
    results = [
        install_antigravity(project_dir, state_dir, output_dir),
        install_claude(project_dir, state_dir, output_dir),
        install_cursor(project_dir, state_dir, output_dir),
        install_windsurf(project_dir, state_dir, output_dir),
    ]
    try:
        results.append(install_codex(project_dir, state_dir, output_dir))
    except FileNotFoundError:
        pass
    return results
