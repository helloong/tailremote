import { t } from './i18n.js';
import { initSession } from './session.js';

export const ALL_DISPLAYS = 'all';

// Only hosts that publish the desktop rectangle can map pointer input across every display.
function canViewAll(host) {
  const displays = host?.displays || [];
  return host?.desktop?.width > 0 && host.desktop.height > 0 && displays.length > 1 &&
    displays.every((d) => d.bounds?.width > 0 && d.bounds.height > 0);
}

export function displayChoices(host) {
  const displays = host?.displays || [];
  if (!canViewAll(host)) return displays;
  const label = displays.map((_, i) => i + 1).join('+');
  const { width, height } = host.desktop;
  return [...displays, { id: ALL_DISPLAYS, label, name: `${t('panel.displays')} ${label}`, width, height }];
}

// Finds the display under a desktop-normalized point, pulling points in the gaps between displays onto the nearest one.
export function locateOnDesktop({ desktop, displays }, { x, y }) {
  const px = desktop.x + x * (desktop.width - 1);
  const py = desktop.y + y * (desktop.height - 1);
  let best = null;
  for (const { id, bounds: b } of displays) {
    const cx = Math.max(b.x, Math.min(b.x + b.width - 1, px));
    const cy = Math.max(b.y, Math.min(b.y + b.height - 1, py));
    const distance = Math.hypot(px - cx, py - cy);
    if (best && distance >= best.distance) continue;
    best = {
      distance,
      displayId: id,
      norm: { x: (cx - b.x) / Math.max(1, b.width - 1), y: (cy - b.y) / Math.max(1, b.height - 1) },
      desktop: { x: (cx - desktop.x) / Math.max(1, desktop.width - 1), y: (cy - desktop.y) / Math.max(1, desktop.height - 1) },
    };
  }
  return best;
}

const geometry = ({ desktop, displays }) =>
  JSON.stringify([desktop, displays.map((d) => [d.id, d.bounds, d.pixelWidth, d.pixelHeight])]);

// Lays out one <video> per display inside `surface`, which zoom.js sizes and moves as if it were a single video.
// The primary session keeps all input and audio; the extra sessions only receive video.
export function createAllDisplays({ surface, video, streamKey, sessionOptions }) {
  const extras = [];
  let view = null;

  const canvas = (axis) => {
    const native = axis === 'width' ? video.videoWidth : video.videoHeight;
    if (!view || !native) return native;
    return Math.round((view.desktop[axis] * view.primary.pixelWidth) / view.primary.bounds.width);
  };
  Object.defineProperties(surface, {
    videoWidth: { get: () => canvas('width') },
    videoHeight: { get: () => canvas('height') },
  });
  for (const type of ['resize', 'emptied']) {
    video.addEventListener(type, () => surface.dispatchEvent(new Event(type)));
  }

  function place(element, bounds) {
    const percent = (value, total) => `${(value * 100) / total}%`;
    Object.assign(element.style, bounds ? {
      left: percent(bounds.x - view.desktop.x, view.desktop.width),
      top: percent(bounds.y - view.desktop.y, view.desktop.height),
      width: percent(bounds.width, view.desktop.width),
      height: percent(bounds.height, view.desktop.height),
    } : { left: '', top: '', width: '', height: '' });
  }

  function addExtra() {
    const element = document.createElement('video');
    element.autoplay = element.muted = element.playsInline = true;
    const extra = { element, display: null, key: '' };
    extra.session = initSession({ ...sessionOptions(() => extra.display), video: element, secondary: true });
    surface.append(element);
    extras.push(extra);
  }

  return {
    get active() { return Boolean(view); },
    // Shows every display of `host` around `primary`, or only the primary video without a host.
    layout(primary, host = null) {
      view = host && { desktop: host.desktop, displays: host.displays, primary };
      const others = view ? view.displays.filter((d) => d.id !== primary.id) : [];
      while (extras.length < others.length) addExtra();
      extras.forEach((extra, i) => {
        extra.display = others[i] ?? null;
        extra.element.hidden = !extra.display;
        if (extra.display) place(extra.element, extra.display.bounds);
        else extra.session.stopSession();
      });
      place(video, view && primary.bounds);
      surface.dispatchEvent(new Event('resize'));
    },
    locate: (point) => locateOnDesktop(view, point),
    isStale: (host) => Boolean(view) && geometry(host) !== geometry(view),
    // Starts the extra streams, and restarts those whose display or stream settings changed.
    connect() {
      for (const extra of extras) {
        if (!extra.display) continue;
        const key = streamKey(extra.display);
        const state = extra.session.current?.pc.connectionState ?? 'closed';
        if (extra.key === key && !['disconnected', 'failed', 'closed'].includes(state)) continue;
        extra.key = key;
        extra.session.connect();
      }
    },
    stop() {
      for (const extra of extras) extra.session.stopSession();
    },
    retireOnPageHide() {
      for (const extra of extras) extra.session.retireOnPageHide();
    },
  };
}
