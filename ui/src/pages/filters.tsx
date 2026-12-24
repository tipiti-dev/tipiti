import { useState } from 'preact/hooks';
import type { ListConfig, ListStatus, PolicyConfig } from '../api.gen.ts';
import { post } from '../api.ts';
import { Lines, Num, Select, Text, Toggle } from '../fields.tsx';
import { ago, bytes, number } from '../format.ts';
import { usePolling, useStore } from '../store.ts';
import { Action, Badge, Card, Empty } from '../ui.tsx';

const ADGUARD = 'https://adguardteam.github.io/HostlistsRegistry/assets';
const HAGEZI = 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock';

/** Well-known lists. Nothing here is downloaded until the user adds it. */
const CATALOG: [id: string, name: string, url: string, about: string][] = [
  ['adguard-dns', 'AdGuard DNS filter', `${ADGUARD}/filter_1.txt`, 'Ads and trackers; few false positives'],
  ['hagezi-light', 'HaGeZi Light', `${HAGEZI}/light.txt`, 'Ads and trackers; relaxed'],
  ['hagezi-pro', 'HaGeZi Pro', `${HAGEZI}/pro.txt`, 'Ads, trackers and metrics; stricter'],
  [
    'hagezi-tif-mini',
    'HaGeZi Threat Intelligence mini',
    `${HAGEZI}/tif.mini.txt`,
    'Malware, phishing and scams',
  ],
  ['oisd-small', 'OISD small', 'https://small.oisd.nl', 'Ads; made to break nothing'],
  ['oisd-big', 'OISD big', 'https://big.oisd.nl', 'Ads, trackers, malware'],
  [
    'stevenblack',
    'StevenBlack hosts',
    'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
    'Ads and malware',
  ],
  [
    'easylist',
    'EasyList',
    'https://easylist.to/easylist/easylist.txt',
    'URL and cosmetic rules, for inspected devices',
  ],
  [
    'easyprivacy',
    'EasyPrivacy',
    'https://easylist.to/easylist/easyprivacy.txt',
    'Tracker URLs, for inspected devices',
  ],
];

export const slug = (text: string) =>
  text
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);

/** An id based on `name` that is not in `taken`. */
export function uniqueId(name: string, taken: string[]): string {
  const base = slug(name) || 'item';
  let id = base;
  for (let n = 2; taken.includes(id) || id === 'custom'; n++) id = `${base}-${n}`;
  return id;
}

export function Filters() {
  const store = useStore();
  const { data, reload } = usePolling<ListStatus[]>('/lists', 5);
  const lists = store.value<ListConfig[]>('filter.list');
  const setLists = (next: ListConfig[]) => store.set('filter.list', next);
  const [url, setUrl] = useState('');
  const add = (name: string, location: string, id?: string) =>
    setLists([
      ...lists,
      {
        id: uniqueId(
          id ?? name,
          lists.map((l) => l.id),
        ),
        name,
        url: location,
        enabled: true,
        kind: 'block',
      },
    ]);
  const addUrl = (event: Event) => {
    event.preventDefault();
    const name = url
      .trim()
      .replace(/^https?:\/\//, '')
      .split(/[?#]/)[0]
      ?.split('/')
      .filter(Boolean)
      .slice(-2)
      .join(' ');
    add(name || 'List', url.trim());
    setUrl('');
  };
  const missing = CATALOG.filter(([, , location]) => !lists.some((l) => l.url === location));
  return (
    <>
      <Card
        title="Lists"
        help="Lists update in the background. A failed or damaged download never replaces a working version."
        actions={
          <Action
            run={async () => {
              await post('/lists/update', {});
              setTimeout(reload, 1500);
            }}
          >
            Update all now
          </Action>
        }
      >
        <Toggle
          path="filter.enabled"
          label="Filter queries"
          help="Off answers everything and keeps the lists."
        />
        {lists.length === 0 && <Empty>No lists yet. Add one below.</Empty>}
        <ul class="items">
          {lists.map((list, index) => (
            <ListItem
              key={list.id}
              index={index}
              list={list}
              status={data?.find((s) => s.id === list.id && s.url === list.url)}
              remove={() => setLists(lists.filter((l) => l !== list))}
            />
          ))}
        </ul>
        <form class="filters" onSubmit={addUrl}>
          <input
            placeholder="https://… or a file path on the server"
            aria-label="Address of a list"
            required
            value={url}
            onInput={(e) => setUrl(e.currentTarget.value)}
          />
          <button type="submit">Add list</button>
        </form>
        {missing.length > 0 && (
          <details>
            <summary>Well-known lists</summary>
            <ul class="items">
              {missing.map(([id, name, location, about]) => (
                <li key={id} class="row">
                  <div class="grow">
                    <strong>{name}</strong>
                    <p class="help">{about}</p>
                  </div>
                  <button type="button" onClick={() => add(name, location, id)}>
                    Add
                  </button>
                </li>
              ))}
            </ul>
          </details>
        )}
        <Num
          path="filter.update_hours"
          label="Update every"
          unit="hours"
          help="0 updates only when you ask."
        />
      </Card>

      <Card
        title="Your rules"
        help={
          <>
            One per line. <code>example.com</code> or <code>||example.com^</code> blocks a domain and its
            subdomains, and <code>@@||example.com^</code> allows them. Your rules win over all lists.
          </>
        }
      >
        <Lines
          path="filter.rules"
          label="Rules"
          rows={6}
          placeholder={'ads.example.com\n@@||shop.example.com^'}
        />
      </Card>

      <Policies lists={lists} />
    </>
  );
}

function ListItem(props: {
  index: number;
  list: ListConfig;
  status: ListStatus | undefined;
  remove: () => void;
}) {
  const { list, status } = props;
  const path = `filter.list.${props.index}`;
  const state = () => {
    if (!list.enabled) return <Badge kind="plain">Off</Badge>;
    if (status?.error) return <Badge kind="bad">Not updated</Badge>;
    if (!status?.updated) return <Badge kind="warning">Waiting for download</Badge>;
    return <Badge kind="good">Active</Badge>;
  };
  return (
    <li>
      <details>
        <summary class="row">
          <span class="grow">
            <strong>{list.name || list.id}</strong> {state()}
            <span class="help">
              {status && status.updated > 0
                ? `${number(status.domains)} domains, ${number(status.skipped)} rules only for inspected devices or unsupported, ${bytes(status.bytes)}, changed ${ago(status.updated)}`
                : 'Not downloaded yet'}
            </span>
            {status?.error && <span class="issue">{status.error}</span>}
          </span>
        </summary>
        <div class="grid">
          <Toggle path={`${path}.enabled`} label="Use this list" />
          <Text path={`${path}.name`} label="Name" />
          <Text path={`${path}.url`} label="Address" />
          <Select
            path={`${path}.kind`}
            label="Purpose"
            options={[
              ['block', 'Block its domains'],
              ['allow', 'Allow its domains'],
            ]}
          />
          <Text path={`${path}.id`} label="Id" help="Shown as the reason for a block." />
        </div>
        <div class="actions">
          <Action run={() => post('/lists/update', { id: list.id })} disabled={!status}>
            Update now
          </Action>
          <button type="button" class="danger" onClick={props.remove}>
            Remove
          </button>
        </div>
      </details>
    </li>
  );
}

function Policies({ lists }: { lists: ListConfig[] }) {
  const store = useStore();
  const policies = store.value<PolicyConfig[]>('policy');
  const add = () =>
    store.set('policy', [
      ...policies,
      {
        name: uniqueId(
          policies.some((p) => p.name === 'default') ? 'policy' : 'default',
          policies.map((p) => p.name),
        ),
        blocking: true,
        lists: [],
        block: [],
        allow: [],
      },
    ]);
  return (
    <Card
      title="Policies"
      help="A policy decides what a device may reach. Devices without one use “default”, which applies every list until you change it here."
      actions={
        <button type="button" onClick={add}>
          Add policy
        </button>
      }
    >
      {policies.length === 0 && <Empty>Every device uses all lists.</Empty>}
      <ul class="items">
        {policies.map((policy, index) => {
          const path = `policy.${index}`;
          const toggle = (id: string) =>
            store.set(
              `${path}.lists`,
              policy.lists.includes(id) ? policy.lists.filter((l) => l !== id) : [...policy.lists, id],
            );
          return (
            <li key={index}>
              <details>
                <summary>
                  <strong>{policy.name}</strong>{' '}
                  <span class="help">
                    {policy.blocking
                      ? policy.lists.length === 0
                        ? 'All lists'
                        : `${policy.lists.length} of ${lists.length} lists`
                      : 'Blocks nothing'}
                  </span>
                </summary>
                <div class="grid">
                  <Text path={`${path}.name`} label="Name" />
                  <Toggle path={`${path}.blocking`} label="Block" help="Off lets everything through." />
                  <fieldset class="field wide" data-path="policy.*.lists">
                    <legend>Lists</legend>
                    <div class="chips">
                      <button
                        type="button"
                        class="chip"
                        aria-pressed={policy.lists.length === 0}
                        onClick={() => store.set(`${path}.lists`, [])}
                      >
                        All
                      </button>
                      {lists.map((list) => (
                        <button
                          key={list.id}
                          type="button"
                          class="chip"
                          aria-pressed={policy.lists.includes(list.id)}
                          onClick={() => toggle(list.id)}
                        >
                          {list.name || list.id}
                        </button>
                      ))}
                    </div>
                  </fieldset>
                  <Lines path={`${path}.block`} label="Always block" placeholder="games.example.com" />
                  <Lines path={`${path}.allow`} label="Always allow" placeholder="school.example.com" />
                </div>
                <button
                  type="button"
                  class="danger"
                  onClick={() =>
                    store.set(
                      'policy',
                      policies.filter((_, n) => n !== index),
                    )
                  }
                >
                  Remove policy
                </button>
              </details>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
