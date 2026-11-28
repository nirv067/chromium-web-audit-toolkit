import pytest

from chromium_audit.browser import Browser
from chromium_audit.models import Action
from chromium_audit.storage import AuditError


class FakeBridge:
    def __init__(self):
        self.cdp_calls = []
        self.eval_calls = []

    def call(self, cmd, timeout=30):
        if cmd['type'] == 'cdp':
            self.cdp_calls.append((cmd['method'], cmd.get('params', {})))
            return {'result': {}}
        if cmd['type'] == 'eval':
            self.eval_calls.append(cmd['expression'])
            return {'value': None}
        if cmd['type'] == 'list_tabs':
            return [{'tabId': 7, 'url': 'https://app.test/', 'title': 'Fixture', 'active': True}]
        if cmd['type'] in {'attach', 'activate_tab', 'detach'}:
            return {}
        return {}


def _run():
    return {'tab_id': 7, 'origin': 'https://app.test', 'spec': {'allow_private_network': True}}


def test_touch_emulation_and_restore():
    bridge = FakeBridge()
    b = Browser(bridge)
    run = _run()

    b.viewport(run, 390, 844)
    assert ('Emulation.setDeviceMetricsOverride',
            {'width': 390, 'height': 844, 'deviceScaleFactor': 1, 'mobile': True}) in bridge.cdp_calls
    assert ('Emulation.setTouchEmulationEnabled',
            {'enabled': True, 'maxTouchPoints': 5}) in bridge.cdp_calls

    bridge.cdp_calls.clear()
    b.viewport(run, 1440, 900)
    assert ('Emulation.setDeviceMetricsOverride',
            {'width': 1440, 'height': 900, 'deviceScaleFactor': 1, 'mobile': False}) in bridge.cdp_calls
    assert ('Emulation.setTouchEmulationEnabled',
            {'enabled': False, 'maxTouchPoints': 1}) in bridge.cdp_calls

    bridge.cdp_calls.clear()
    b.restore(run)
    assert any(m == 'Emulation.setTouchEmulationEnabled' and p == {'enabled': False} for m, p in bridge.cdp_calls)
    assert any(m == 'Emulation.clearDeviceMetricsOverride' for m, _ in bridge.cdp_calls)


def test_contenteditable_and_select_filling():
    bridge = FakeBridge()
    b = Browser(bridge)
    run = _run()

    # ContentEditable filling
    b.element_info = lambda r, t: {'x': 10, 'y': 20, 'tag': 'div', 'type': None, 'role': 'textbox',
                                   'disabled': False, 'contenteditable': True}
    res = b.act(run, Action(action='fill', target='.editor', value='Hello Rich Text'), declared=True,
                changes_application_data=True)
    assert res['filled'] is True
    assert ('Input.insertText', {'text': 'Hello Rich Text'}) in bridge.cdp_calls

    # Select dropdown filling
    b.element_info = lambda r, t: {'x': 10, 'y': 20, 'tag': 'select', 'type': 'select-one', 'role': None,
                                   'disabled': False, 'contenteditable': False}
    b.evaluate = lambda r, expr, timeout=30: 'opt2'
    res = b.act(run, Action(action='fill', target='select#country', value='opt2'), declared=True,
                changes_application_data=True)
    assert res == {'filled': True, 'value': 'opt2'}

    # Password and file remain blocked
    b.element_info = lambda r, t: {'x': 10, 'y': 20, 'tag': 'input', 'type': 'password', 'role': None,
                                   'disabled': False, 'contenteditable': False}
    with pytest.raises(AuditError) as exc:
        b.act(run, Action(action='fill', target='input[type=password]', value='secret'), declared=True,
              changes_application_data=True)
    assert exc.value.code == 'manual_input'


def test_drag_and_drop_simulation():
    bridge = FakeBridge()
    b = Browser(bridge)
    run = _run()

    targets = {
        '#card-1': {'x': 100.0, 'y': 200.0, 'tag': 'div', 'type': None, 'role': None, 'disabled': False},
        '#column-2': {'x': 300.0, 'y': 200.0, 'tag': 'div', 'type': None, 'role': None, 'disabled': False},
    }
    b.element_info = lambda r, t: targets[t]

    with pytest.raises(AuditError) as exc:
        b.act(run, Action(action='drag', target='#card-1', value='#column-2'), declared=False)
    assert exc.value.code == 'journey_required'

    res = b.act(run, Action(action='drag', target='#card-1', value='#column-2'), declared=True)
    assert res['dragged'] is True
    types = [p['type'] for m, p in bridge.cdp_calls if m == 'Input.dispatchMouseEvent']
    assert types[0] == 'mouseMoved'
    assert types[1] == 'mousePressed'
    assert types[-1] == 'mouseReleased'
    assert types.count('mouseMoved') == 9  # initial move + 8 interpolated steps

    # Offset drag
    bridge.cdp_calls.clear()
    res2 = b.act(run, Action(action='drag', target='#card-1', value='offset:50,-10'), declared=True)
    assert res2['dragged'] is True
    last_release = [p for m, p in bridge.cdp_calls if m == 'Input.dispatchMouseEvent' and p['type'] == 'mouseReleased'][-1]
    assert last_release['x'] == 150.0
    assert last_release['y'] == 190.0


def test_extended_keyboard_and_modifiers():
    bridge = FakeBridge()
    b = Browser(bridge)
    run = _run()

    for key in ['Backspace', 'Delete', 'ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown']:
        bridge.cdp_calls.clear()
        res = b.act(run, Action(action='press_key', value=key), declared=True)
        assert res == {'key': key}
        assert len(bridge.cdp_calls) == 2

    bridge.cdp_calls.clear()
    res = b.act(run, Action(action='press_key', value='Shift+Tab'), declared=True)
    assert res == {'key': 'Shift+Tab'}
    down_params = bridge.cdp_calls[0][1]
    assert down_params['key'] == 'Tab'
    assert down_params['modifiers'] == 8

    bridge.cdp_calls.clear()
    res = b.act(run, Action(action='press_key', value='Control+a'), declared=True)
    assert res == {'key': 'Control+a'}
    down_params = bridge.cdp_calls[0][1]
    assert down_params['key'] == 'a'
    assert down_params['code'] == 'KeyA'
    assert down_params['modifiers'] == 2


def test_scroll_actions():
    bridge = FakeBridge()
    b = Browser(bridge)
    run = _run()

    assert b.act(run, Action(action='scroll', value='bottom')) == {'scrolled': True}
    assert any('scrollHeight' in expr for expr in bridge.eval_calls)

    bridge.eval_calls.clear()
    assert b.act(run, Action(action='scroll', value='350')) == {'scrolled': True}
    assert any('window.scrollBy(0, 350)' in expr for expr in bridge.eval_calls)

    with pytest.raises(AuditError) as exc:
        b.act(run, Action(action='scroll', value='sideways'))
    assert exc.value.code == 'invalid_scroll'


def test_shadow_dom_query_script_generation():
    bridge = FakeBridge()
    b = Browser(bridge)
    b.element_info(_run(), 'my-widget >>> button.save')
    assert len(bridge.eval_calls) == 1
    expr = bridge.eval_calls[0]
    assert 'shadowRoot' in expr
    assert 'my-widget >>> button.save' in expr


def test_audit_spec_rejects_extra_fields():
    from chromium_audit.models import AuditSpec
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        AuditSpec(url='https://dev-sentinalgrid.dev4fun.science', unknown_client_field='ignored')

