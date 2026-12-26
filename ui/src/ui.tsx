import type { ComponentChildren } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';

export function Card(props: {
  title: string;
  help?: ComponentChildren;
  actions?: ComponentChildren;
  id?: string;
  children: ComponentChildren;
}) {
  return (
    <section class="card" id={props.id}>
      <header>
        <div>
          <h2>{props.title}</h2>
          {props.help && <p class="help">{props.help}</p>}
        </div>
        {props.actions && <div class="actions">{props.actions}</div>}
      </header>
      {props.children}
    </section>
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
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <button type="button" class={props.kind ?? ''} disabled={busy || props.disabled} onClick={click}>
        {props.children}
      </button>
      {error && (
        <span class="issue" role="alert">
          {error}
        </span>
      )}
    </>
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

export function Empty(props: { children: ComponentChildren }) {
  return <p class="empty">{props.children}</p>;
}

export function Meter(props: {
  label: string;
  used: number;
  limit: number;
  show: (value: number) => string;
}) {
  const share = props.limit === 0 ? 0 : Math.min(1, props.used / props.limit);
  const level = share > 0.95 ? 'full' : share > 0.8 ? 'high' : '';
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
