import type { ComponentChildren } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import { messageOf, whileVisible } from './api.ts';
import { ago } from './format.ts';
import { useStore } from './store.ts';

/**
 * Settings that two paired instances share. On the second one they are shown,
 * and changed on the first.
 */
export function Shared({ children }: { children: ComponentChildren }) {
  const first = useStore((s) => s.first);
  return (
    <fieldset class="shared" disabled={first !== null}>
      {children}
    </fieldset>
  );
}

/** Says where settings are changed that are disabled here. */
function SharedNote() {
  const first = useStore((s) => s.first);
  if (first === null) return null;
  return (
    <p class="help">
      Changed on “{first}”, see <a href="#settings/pairing">Pairing</a>.
    </p>
  );
}

export function Card(props: {
  title: string;
  /** What paired instances share: the content, or the actions too. */
  shared?: 'content' | 'all';
  help?: ComponentChildren;
  actions?: ComponentChildren;
  /** The page and a name, such as `dns/routes`, which a link then leads to. */
  id?: string;
  children: ComponentChildren;
}) {
  return (
    <section class="card" id={props.id}>
      <header>
        <div>
          <h2>{props.title}</h2>
          {props.help && <p class="help">{props.help}</p>}
          {props.shared && <SharedNote />}
        </div>
        {props.actions && (
          <div class="actions">
            {props.shared === 'all' ? <Shared>{props.actions}</Shared> : props.actions}
          </div>
        )}
      </header>
      {props.shared ? <Shared>{props.children}</Shared> : props.children}
    </section>
  );
}

/** The section that is being read: the last one that begins in the upper part of the window. */
export function sectionAt(tops: number[], height: number): number {
  return Math.max(
    0,
    tops.findLastIndex((top) => top < height * 0.3),
  );
}

/**
 * The section at the end of a page, where the last ones are too short to reach
 * the upper part: the one that a link led to if it can be seen, or the last one.
 */
export function sectionAtEnd(tops: number[], height: number, linked: number): number {
  const top = tops[linked];
  return top !== undefined && top >= 0 && top < height ? linked : tops.length - 1;
}

/** Links to the cards of a long page. */
export function Sections({ items }: { items: [id: string, label: string][] }) {
  const [current, setCurrent] = useState(0);
  useEffect(() => {
    const follow = () => {
      const tops = items.map(([id]) => document.getElementById(id)?.getBoundingClientRect().top ?? 0);
      const { scrollTop, clientHeight, scrollHeight } = document.documentElement;
      const isAtEnd = scrollTop > 0 && scrollTop + clientHeight >= scrollHeight - 2;
      const linked = items.findIndex(([id]) => location.hash === `#${id}`);
      setCurrent(isAtEnd ? sectionAtEnd(tops, clientHeight, linked) : sectionAt(tops, clientHeight));
    };
    follow();
    addEventListener('scroll', follow, { passive: true });
    // From one section at the end to another, nothing scrolls.
    addEventListener('hashchange', follow);
    return () => {
      removeEventListener('scroll', follow);
      removeEventListener('hashchange', follow);
    };
  }, [items]);
  return (
    <nav class="sections" aria-label="Sections of this page">
      {items.map(([id, label], index) => (
        <a key={id} href={`#${id}`} aria-current={index === current ? 'location' : undefined}>
          {label}
        </a>
      ))}
    </nav>
  );
}

export function Badge(props: { kind: 'good' | 'warning' | 'bad' | 'plain'; children: ComponentChildren }) {
  const icon = { good: '●', warning: '▲', bad: '✕', plain: '' }[props.kind];
  return (
    <span class={`badge ${props.kind}`}>
      {icon && <span aria-hidden="true">{icon}</span>} {props.children}
    </span>
  );
}

/** A button that shows progress and reports its own failure. */
export function Action(props: {
  run: () => Promise<unknown>;
  kind?: 'primary' | 'danger' | 'link';
  confirm?: string;
  disabled?: boolean;
  /** The button of a form, which Enter in a field presses. */
  submit?: boolean;
  children: ComponentChildren;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const click = async () => {
    if (props.confirm && !window.confirm(props.confirm)) return;
    setBusy(true);
    setError('');
    try {
      await props.run();
    } catch (failure) {
      setError(messageOf(failure));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <button
        type={props.submit ? 'submit' : 'button'}
        class={props.kind ?? ''}
        disabled={busy || props.disabled}
        onClick={click}
      >
        {props.children}
      </button>
      {error && (
        // An error in the file points at its place with lines of their own.
        <span class={`issue${error.includes('\n') ? ' code' : ''}`} role="alert">
          {error}
        </span>
      )}
    </>
  );
}

/** A button that asks for a file of this computer, and reports what is wrong with it. */
export function ChooseFile(props: {
  run: (file: File) => Promise<unknown>;
  accept: string;
  kind?: 'link';
  confirm?: string;
  children: ComponentChildren;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [error, setError] = useState('');
  return (
    <>
      <button
        type="button"
        class={props.kind ?? ''}
        onClick={() => {
          if (!props.confirm || window.confirm(props.confirm)) input.current?.click();
        }}
      >
        {props.children}
      </button>
      <input
        ref={input}
        type="file"
        hidden
        accept={props.accept}
        onChange={async (e) => {
          const field = e.currentTarget;
          const file = field.files?.[0];
          if (!file) return;
          setError('');
          try {
            await props.run(file);
          } catch (failure) {
            setError(messageOf(failure));
          }
          // So that the same file can be chosen again once it is corrected.
          field.value = '';
        }}
      />
      {error && (
        <span class="issue" role="alert">
          {error}
        </span>
      )}
    </>
  );
}

/** How long blocking can be paused, for the network or a device. */
export const PauseButtons = ({ pause }: { pause: (seconds: number) => () => Promise<unknown> }) => (
  <>
    <span class="muted">Pause for</span>
    <Action run={pause(300)}>5 min</Action>
    <Action run={pause(1800)}>30 min</Action>
    <Action run={pause(7200)}>2 h</Action>
  </>
);

/** Copies a text, where the browser lets a page do that: not without encryption. */
export function Copy({ text }: { text: string }) {
  const [copied, setCopied] = useState('');
  if (!navigator.clipboard) return null;
  return (
    <Action run={() => navigator.clipboard.writeText(text).then(() => setCopied(text))}>
      {copied === text ? 'Copied' : 'Copy'}
    </Action>
  );
}

/** A small button that is either on or off. */
export function Chip(props: {
  on: boolean;
  title?: string;
  onClick: () => void;
  children: ComponentChildren;
}) {
  return (
    <button type="button" class="chip" aria-pressed={props.on} title={props.title} onClick={props.onClick}>
      {props.children}
    </button>
  );
}

/** A section that starts open or closed and then stays as the user leaves it. */
export function Details(props: { open: boolean; children: ComponentChildren }) {
  const [open] = useState(props.open);
  return <details open={open}>{props.children}</details>;
}

/** How long ago, kept current while the data around it stays the same. */
export function Ago({ at }: { at: number }) {
  const [, setTicks] = useState(0);
  useEffect(
    () =>
      whileVisible(() => {
        const tick = () => setTicks((n) => n + 1);
        tick();
        const timer = setInterval(tick, 30_000);
        return () => clearInterval(timer);
      }),
    [],
  );
  return <>{ago(at)}</>;
}

export function Empty(props: { children: ComponentChildren }) {
  return <p class="empty">{props.children}</p>;
}

export function Meter(props: {
  label: string;
  used: number;
  limit: number;
  show: (value: number) => string;
  /** Reaching the limit refuses something. A cache or a log is meant to be full. */
  mayRunOut: boolean;
}) {
  const share = props.limit === 0 ? 0 : Math.min(1, props.used / props.limit);
  const level = !props.mayRunOut ? '' : share > 0.95 ? 'full' : share > 0.8 ? 'high' : '';
  return (
    <div class="meter">
      <div>
        <span>{props.label}</span>
        <span class="muted">
          {props.show(props.used)} of {props.show(props.limit)}
        </span>
      </div>
      <progress class={level} value={share} max={1} aria-label={props.label} />
    </div>
  );
}

/** Width of an element, for charts that fill their container. */
export function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    if (!ref.current) return;
    const observer = new ResizeObserver(([entry]) => entry && setWidth(entry.contentRect.width));
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, []);
  return [ref, width] as const;
}
