// Form controls bound to a setting by its path. `test/coverage.test.ts` checks
// that every setting of the configuration has one.
import type { ComponentChildren } from 'preact';
import { useEffect, useId, useState } from 'preact/hooks';
import { bytes, parseBytes } from './format.ts';
import { same, useStore } from './store.ts';

interface Common {
  path: string;
  label: string;
  help?: ComponentChildren;
}

function Field(props: Common & { id: string; wide?: boolean; children: ComponentChildren }) {
  const store = useStore();
  const issue = store.issue(props.path);
  const initial =
    props.path.includes('.') && !/\.\d+\./.test(props.path) ? getDefault(props.path) : undefined;
  const changed = initial !== undefined && !same(store.value(props.path), initial);
  return (
    <div class={`field${props.wide ? ' wide' : ''}${issue ? ' invalid' : ''}`}>
      <div class="field-label">
        <label for={props.id}>{props.label}</label>
        {changed && (
          <button type="button" class="link" onClick={() => store.set(props.path, initial)}>
            Use default
          </button>
        )}
      </div>
      {props.children}
      {issue && <p class="issue">{issue}</p>}
      {props.help && <p class="help">{props.help}</p>}
    </div>
  );

  function getDefault(path: string) {
    let value: unknown = store.defaults;
    for (const key of path.split('.')) value = (value as Record<string, unknown> | null | undefined)?.[key];
    return value;
  }
}

export function Text(props: Common & { placeholder?: string; wide?: boolean }) {
  const store = useStore();
  const id = useId();
  return (
    <Field {...props} id={id}>
      <input
        id={id}
        value={store.value<string | null>(props.path) ?? ''}
        placeholder={props.placeholder}
        spellcheck={false}
        autocomplete="off"
        onInput={(e) => store.set(props.path, e.currentTarget.value)}
      />
    </Field>
  );
}

export function Num(props: Common & { min?: number; max?: number; unit?: string }) {
  const store = useStore();
  const id = useId();
  return (
    <Field {...props} id={id}>
      <div class="with-unit">
        <input
          id={id}
          type="number"
          min={props.min ?? 0}
          max={props.max}
          value={store.value<number>(props.path)}
          onInput={(e) => {
            const value = e.currentTarget.valueAsNumber;
            if (Number.isSafeInteger(value) && value >= 0) store.set(props.path, value);
          }}
        />
        {props.unit && <span>{props.unit}</span>}
      </div>
    </Field>
  );
}

/** A byte count. Text that is not a size never reaches the draft. */
export function Size(props: Common & { used?: number; minimum: string }) {
  const store = useStore();
  const id = useId();
  const value = store.value<string>(props.path);
  const [text, setText] = useState(value);
  useEffect(() => setText(value), [value]);
  const invalid = parseBytes(text) === null;
  const limit = parseBytes(value) ?? 0;
  return (
    <Field {...props} id={id}>
      <input
        id={id}
        value={text}
        aria-invalid={invalid}
        spellcheck={false}
        onInput={(e) => {
          setText(e.currentTarget.value);
          if (parseBytes(e.currentTarget.value) !== null) store.set(props.path, e.currentTarget.value.trim());
        }}
      />
      {invalid && <p class="issue">Write a size such as 8MiB.</p>}
      <p class="help">
        {props.used !== undefined && limit > 0 && `${bytes(props.used)} in use now. `}
        Minimum {props.minimum}.
      </p>
    </Field>
  );
}

export function Toggle(props: Common & { disabled?: boolean }) {
  const store = useStore();
  const id = useId();
  const issue = store.issue(props.path);
  return (
    <div class="field toggle">
      <input
        id={id}
        type="checkbox"
        role="switch"
        aria-checked={store.value<boolean>(props.path)}
        checked={store.value<boolean>(props.path)}
        disabled={props.disabled}
        onChange={(e) => store.set(props.path, e.currentTarget.checked)}
      />
      <div>
        <label for={id}>{props.label}</label>
        {props.help && <p class="help">{props.help}</p>}
        {issue && <p class="issue">{issue}</p>}
      </div>
    </div>
  );
}

export function Select(props: Common & { options: [value: string, label: string][]; empty?: string }) {
  const store = useStore();
  const id = useId();
  return (
    <Field {...props} id={id}>
      <select
        id={id}
        value={store.value<string | null>(props.path) ?? ''}
        onChange={(e) => store.set(props.path, e.currentTarget.value === '' ? null : e.currentTarget.value)}
      >
        {props.empty && <option value="">{props.empty}</option>}
        {props.options.map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </select>
    </Field>
  );
}

/** One entry per line. Blank lines are kept while typing and dropped on blur. */
export function Lines(props: Common & { placeholder?: string; rows?: number }) {
  const store = useStore();
  const id = useId();
  const saved = store.value<string[]>(props.path).join('\n');
  const [text, setText] = useState(saved);
  const parse = (value: string) =>
    value
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean);
  useEffect(() => {
    setText((current) => (parse(current).join('\n') === saved ? current : saved));
  }, [saved]);
  // Errors of single lines have their own path below this one.
  const inside = store.issues.find(
    (i) => i.path.startsWith(`${props.path}[`) || i.path === props.path,
  )?.message;
  return (
    <Field {...props} id={id} wide>
      <textarea
        id={id}
        rows={props.rows ?? Math.min(12, Math.max(2, text.split('\n').length))}
        placeholder={props.placeholder}
        spellcheck={false}
        value={text}
        onInput={(e) => {
          setText(e.currentTarget.value);
          store.set(props.path, parse(e.currentTarget.value));
        }}
        onBlur={() => setText(saved)}
      />
      {inside && !store.issue(props.path) && <p class="issue">{inside}</p>}
    </Field>
  );
}
