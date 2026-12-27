import test from 'node:test';
import assert from 'node:assert/strict';
import { ALL_DISPLAYS, displayChoices, locateOnDesktop } from '../web/all-displays.js';

// A 1000x500 display left of a 500x1000 one that starts 200 higher; the desktop origin is negative.
const host = {
  desktop: { x: -1000, y: -200, width: 1500, height: 1000 },
  displays: [
    { id: 'left', name: 'Left', bounds: { x: -1000, y: 0, width: 1000, height: 500 } },
    { id: 'right', name: 'Right', bounds: { x: 0, y: -200, width: 500, height: 1000 } },
  ],
};
const at = (px, py) => ({ x: (px + 1000) / 1499, y: (py + 200) / 999 });
const close = (actual, expected) => {
  assert.ok(Math.abs(actual.x - expected.x) < 1e-9 && Math.abs(actual.y - expected.y) < 1e-9,
    `${JSON.stringify(actual)} != ${JSON.stringify(expected)}`);
};

test('the combined view is offered only by hosts that publish the desktop layout', () => {
  assert.deepEqual(displayChoices(host).map((d) => d.id), ['left', 'right', ALL_DISPLAYS]);
  assert.equal(displayChoices(host).at(-1).label, '1+2');
  assert.equal(displayChoices({ ...host, desktop: undefined }).length, 2);
  assert.equal(displayChoices({ ...host, displays: host.displays.slice(0, 1) }).length, 1);
  assert.equal(displayChoices({ ...host, displays: [host.displays[0], { id: 'old' }] }).length, 2);
  assert.deepEqual(displayChoices(undefined), []);
});

test('desktop points resolve to the display under them', () => {
  const left = locateOnDesktop(host, at(-1000, 499));
  assert.equal(left.displayId, 'left');
  close(left.norm, { x: 0, y: 1 });
  close(left.desktop, at(-1000, 499));

  const right = locateOnDesktop(host, at(0, -200));
  assert.equal(right.displayId, 'right');
  close(right.norm, { x: 0, y: 0 });
});

test('points in the gaps move to the nearest display edge', () => {
  const above = locateOnDesktop(host, at(-600, -150));
  assert.equal(above.displayId, 'left');
  close(above.desktop, at(-600, 0));
  close(above.norm, { x: 400 / 999, y: 0 });
});
