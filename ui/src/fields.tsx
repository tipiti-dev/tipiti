// Form controls bound to a setting by its path. `test/panel.test.ts` checks
// that every setting of the configuration has one.
import type { ComponentChildren } from 'preact';
import { useEffect, useId, useRef, useState } from 'preact/hooks';
import { bytes, inLargerUnits, parseBytes } from './format.ts';
import { getPath, same, store, useStore } from './store.ts';

interface Common {
  path: string;
  label: string;
  help?: ComponentChildren;
}

/** For `aria-describedby`: the ids of the parts that are there. */
export const describedBy = (...ids: (string | false | undefined)[]) =>
  ids.filter(Boolean).join(' ') || undefined;

/** The paragraph for an error or a help text below a control, when there is one. */
export const noteBelow = (kind: 'issue' | 'help', id: string, text: ComponentChildren) =>
  !!text && (
    <p class={kind} id={id}>
      {text}
    </p>
  );

/**
 * What a control of a setting needs: an id, the error of the setting, and for
 * `aria-describedby` the ids of the error and the help that are shown below it.
 */
function useControl({ path, help }: Common) {
  const id = useId();
  const issue = useStore((s) => s.issue(path));
  const below = describedBy(issue !== undefined && `${id}-issue`, !!help && `${id}-help`);
  return { id, issue, below };
}

function Field(props: Common & { id: string; wide?: boolean; children: ComponentChildren }) {
  const issue = useStore((s) => s.issue(props.path));
  // Entries of a list have no default.
  const hasDefault = props.path.includes('.') && !/\.\d+\./.test(props.path);
  const changed = useStore((s) => {
    const initial = hasDefault ? getPath(s.defaults, props.path) : undefined;
    // Nothing to go back to: what the user wrote is only theirs to delete.
    const isEmpty = initial === undefined || initial === '' || same(initial, []);
    return !isEmpty && !same(s.value(props.path), initial);
  });
  return (
    <div class={`field${props.wide ? ' wide' : ''}${issue ? ' invalid' : ''}`} data-path={props.path}>
      <div class="field-label">
        <label for={props.id}>{props.label}</label>
        {changed && (
          <button
            type="button"
            class="link"
            title={String(getPath(store.defaults, props.path))}
            onClick={() => store.set(props.path, getPath(store.defaults, props.path))}
          >
            Use default
          </button>
        )}
      </div>
      {props.children}
      {noteBelow('issue', `${props.id}-issue`, issue)}
      {noteBelow('help', `${props.id}-help`, props.help)}
    </div>
  );
}

export function Text(
  props: Common & {
    placeholder?: string;
    wide?: boolean;
    type?: 'time';
    /** The id of a `datalist`. */
    list?: string;
    /** An optional table with nothing but this setting. Without a text, it is removed. */
    table?: string;
    /** Called when an edit is done, with the text from before it and after it. */
    onCommit?: (before: string, after: string) => void;
  },
) {
  const before = useRef('');
  const value = useStore((s) => s.value<string | null>(props.path) ?? '');
  const { id, below } = useControl(props);
  return (
    <Field {...props} id={id}>
      <input
        id={id}
        type={props.type}
        list={props.list}
        value={value}
        aria-describedby={below}
        placeholder={props.placeholder}
        spellcheck={false}
        autocomplete="off"
        onInput={(e) => {
          const text = e.currentTarget.value;
          if (props.table && !text) store.set(props.table, undefined);
          else store.set(props.path, text);
        }}
        onFocus={() => {
          before.current = value;
        }}
        onChange={(e) => {
          props.onCommit?.(before.current, e.currentTarget.value);
          before.current = e.currentTarget.value;
        }}
      />
    </Field>
  );
}

/**
 * The text of an input whose text is not always a value. While it cannot be
 * read, the draft gets back what it had when editing began: a half erased
 * number must not stay there, not even after a change of the page.
 */
function useTypedText<T extends string | number>(
  value: T,
  read: (text: string) => T | null,
  change: (value: T) => void,
) {
  const resets = useStore((s) => s.resets);
  const [text, setText] = useState(String(value));
  /** What the draft holds through this input. */
  const own = useRef(value);
  /** The last value before the editing that goes on now. */
  const before = useRef(value);
  // Another value, or a draft that was thrown away, replaces what was typed.
  const follow = () => {
    own.current = before.current = value;
    setText(String(value));
  };
  useEffect(() => {
    if (value !== own.current) follow();
  }, [value]);
  useEffect(follow, [resets]);
  return {
    value: text,
    'aria-invalid': read(text) === null,
    onFocus: () => {
      before.current = value;
    },
    onInput: (e: { currentTarget: HTMLInputElement }) => {
      const typed = e.currentTarget.value;
      setText(typed);
      own.current = read(typed) ?? before.current;
      if (own.current !== value) change(own.current);
    },
  };
}

/**
 * A whole number. The input keeps its own text, so that it can be emptied and
 * typed again; only a number reaches `onValue`.
 */
export function NumberInput(props: {
  id: string;
  value: number;
  min: number;
  max?: number | undefined;
  /** The smallest number that `onValue` gets. */
  least?: number;
  describedBy?: string | undefined;
  onValue: (value: number) => void;
}) {
  const read = (text: string) => {
    const number = Number(text);
    return text !== '' && Number.isSafeInteger(number) && number >= (props.least ?? 0) ? number : null;
  };
  const typed = useTypedText(props.value, read, props.onValue);
  const invalid = typed['aria-invalid'];
  return (
    <>
      <input
        {...typed}
        id={props.id}
        type="number"
        min={props.min}
        max={props.max}
        aria-describedby={describedBy(invalid && `${props.id}-number`, props.describedBy)}
      />
      {noteBelow('issue', `${props.id}-number`, invalid && 'Write a whole number.')}
    </>
  );
}

export function Num(props: Common & { min?: number; max?: number; unit?: string }) {
  const value = useStore((s) => s.value<number>(props.path));
  const larger = inLargerUnits(value, props.unit ?? '');
  const { id, below } = useControl(props);
  return (
    <Field {...props} id={id}>
      <div class="with-unit">
        <NumberInput
          id={id}
          value={value}
          min={props.min ?? 0}
          max={props.max}
          describedBy={below}
          onValue={(value) => store.set(props.path, value)}
        />
        {props.unit && (
          <span>
            {props.unit}
            {larger && ` (${larger})`}
          </span>
        )}
      </div>
    </Field>
  );
}

/** A byte count. Text that is not a size never reaches the draft. */
export function Size(props: Common & { used?: number; minimum: string }) {
  const value = useStore((s) => s.value<string>(props.path) ?? '');
  const { id, below } = useControl(props);
  const typed = useTypedText(
    value,
    (text) => (parseBytes(text) === null ? null : text.trim()),
    (size) => store.set(props.path, size),
  );
  const invalid = typed['aria-invalid'];
  const limit = parseBytes(value) ?? 0;
  return (
    <Field {...props} id={id}>
      <input
        {...typed}
        id={id}
        aria-describedby={describedBy(invalid && `${id}-size`, `${id}-limits`, below)}
        spellcheck={false}
      />
      {noteBelow('issue', `${id}-size`, invalid && 'Write a size such as 8MiB.')}
      <p class="help" id={`${id}-limits`}>
        {props.used !== undefined && limit > 0 && `${bytes(props.used)} in use now. `}
        Minimum {props.minimum}.
      </p>
    </Field>
  );
}

/** A switch without a text beside it, for a row that says what it is about. */
export function Switch({ path, label }: Common) {
  const value = useStore((s) => s.value<boolean>(path));
  return (
    <input
      class="switch"
      type="checkbox"
      role="switch"
      aria-label={label}
      aria-checked={value}
      checked={value}
      data-path={path}
      onChange={(e) => store.set(path, e.currentTarget.checked)}
    />
  );
}

/** A switch with a text beside it. What it changes is up to its owner. */
export function LabeledSwitch(props: {
  label: string;
  value: boolean;
  onChange: (value: boolean) => void;
  help?: ComponentChildren;
  issue?: string;
  path?: string;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div class="field toggle" data-path={props.path}>
      <input
        id={id}
        class="switch"
        type="checkbox"
        role="switch"
        aria-checked={props.value}
        checked={props.value}
        disabled={props.disabled}
        aria-describedby={describedBy(
          props.issue !== undefined && `${id}-issue`,
          !!props.help && `${id}-help`,
        )}
        onChange={(e) => props.onChange(e.currentTarget.checked)}
      />
      <div>
        <label for={id}>{props.label}</label>
        {noteBelow('help', `${id}-help`, props.help)}
        {noteBelow('issue', `${id}-issue`, props.issue)}
      </div>
    </div>
  );
}

export function Toggle(props: Common & { disabled?: boolean }) {
  const value = useStore((s) => s.value<boolean>(props.path));
  const issue = useStore((s) => s.issue(props.path));
  return (
    <LabeledSwitch {...props} value={value} issue={issue} onChange={(next) => store.set(props.path, next)} />
  );
}

/** `empty` is the label for a setting that is not there. */
export function Select(
  props: Common & { options: [value: string | boolean, label: string][]; empty?: string },
) {
  const value = useStore((s) => String(s.value<string | boolean | null>(props.path) ?? ''));
  const { id, below } = useControl(props);
  return (
    <Field {...props} id={id}>
      <select
        id={id}
        value={value}
        aria-describedby={below}
        onChange={(e) => {
          const chosen = props.options.find(([value]) => String(value) === e.currentTarget.value);
          store.set(props.path, chosen?.[0] ?? null);
        }}
      >
        {props.empty && <option value="">{props.empty}</option>}
        {props.options.map(([value, label]) => (
          <option key={String(value)} value={String(value)}>
            {label}
          </option>
        ))}
      </select>
    </Field>
  );
}

/** One entry per line. Blank lines are kept while typing and dropped on blur. */
export function Lines(props: Common & { placeholder?: string; rows?: number }) {
  // A removed entry has no lines for a moment.
  const saved = useStore((s) => (s.value<string[] | undefined>(props.path) ?? []).join('\n'));
  // Errors of single lines have their own path below this one.
  const inside = useStore((s) => (s.issue(props.path) === undefined ? s.issueWithin(props.path) : undefined));
  const { id, below } = useControl(props);
  const [text, setText] = useState(saved);
  const parse = (value: string) =>
    value
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean);
  useEffect(() => {
    setText((current) => (parse(current).join('\n') === saved ? current : saved));
  }, [saved]);
  return (
    <Field {...props} id={id} wide>
      <textarea
        id={id}
        rows={props.rows ?? Math.min(12, Math.max(2, text.split('\n').length))}
        placeholder={props.placeholder}
        spellcheck={false}
        value={text}
        aria-describedby={describedBy(inside !== undefined && `${id}-line`, below)}
        onInput={(e) => {
          setText(e.currentTarget.value);
          store.set(props.path, parse(e.currentTarget.value));
        }}
        onBlur={() => setText(saved)}
      />
      {noteBelow('issue', `${id}-line`, inside)}
    </Field>
  );
}
