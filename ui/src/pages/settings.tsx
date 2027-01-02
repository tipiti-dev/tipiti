import { useEffect, useRef, useState } from 'preact/hooks';
import type { ApiToken, Capabilities, CreatedToken, RawConfig, Status, TokenScope } from '../api.gen.ts';
import { call, get, post, startSession } from '../api.ts';
import { AccessHelp, Bind } from '../bind.tsx';
import { Lines, Num, Select, Size, Text, Toggle } from '../fields.tsx';
import { bytes, calendarDate, parseBytes } from '../format.ts';
import { isSaveShortcut } from '../lead.ts';
import { LogServer } from '../log-server.tsx';
import { LOG_MODES, PREFERRED, TOKEN_SCOPES } from '../options.ts';
import { Pairing } from '../pairing.tsx';
import { type Review, store, usePolling, useStore } from '../store.ts';
import { download, hasPasswords, readSettings } from '../transfer.ts';
import { Action, Card, ChooseFile, Copy, Empty, Sections } from '../ui.tsx';

const SECTIONS: [id: string, label: string][] = [
  ['settings/panel', 'Control panel'],
  ['settings/limits', 'Limits'],
  ['settings/privacy', 'Privacy'],
  ['settings/log-server', 'Log server'],
  ['settings/rebinding', 'DNS rebinding'],
  ['settings/authorities', 'Authorities'],
  ['settings/password', 'Password'],
  ['settings/tokens', 'API tokens'],
  ['settings/pairing', 'Pairing'],
  ['settings/file', 'File'],
];

export function Settings({ capabilities }: { capabilities?: Capabilities }) {
  return (
    <>
      <Sections items={SECTIONS} />
      <Card
        title="Control panel"
        id="settings/panel"
        help="Changing the address takes effect at once. If the new one cannot be used, the old one stays."
      >
        <Toggle
          path="panel.enabled"
          label="Serve the panel and API"
          help="When off, only the configuration file can turn it on again."
        />
        <Bind path="panel.bind" label="Open the panel on" />
        <div class="grid">
          <Text path="server.name" label="Name of this server" />
          <Num path="panel.port" label="Port" min={1} max={65535} />
          <Select
            path="panel.tls"
            label="Encryption"
            options={[
              ['auto', 'HTTPS, and plain HTTP on this machine'],
              ['required', 'HTTPS only'],
              ['off', 'None: behind a reverse proxy with HTTPS'],
            ]}
          />
          <Num path="panel.session_hours" label="Stay logged in for" unit="hours" min={1} />
        </div>
        <div class="halves">
          <Text path="panel.cert" label="Certificate file" placeholder="Self-signed" />
          <Text path="panel.key" label="Key file" placeholder="Self-signed" />
          <Lines path="panel.allow" label="Clients that may open the panel" help={<AccessHelp />} />
          <Lines
            path="panel.hosts"
            label="Host names of the panel"
            placeholder="dns.home.example"
            help="IP addresses and localhost always work. Other names must be listed, which stops attacks through DNS."
          />
        </div>
      </Card>

      <Limits />

      <Card title="Privacy" id="settings/privacy" shared="all">
        <div class="grid">
          <Select
            path="log.queries"
            label="Queries in the log"
            options={LOG_MODES}
            help="Counters and charts work in every case. A policy can have its own choice."
          />
          <Num
            path="log.keep_days"
            label="Delete entries after"
            unit="days"
            help="0 keeps them until the log is full."
          />
        </div>
        <div class="halves">
          <Lines
            path="log.exclude"
            label="Names that are never in the log"
            placeholder="bank.example"
            help="With their subdomains. Counters and the chart still count them. Entries from before stay."
          />
        </div>
        <Toggle
          path="log.anonymize"
          label="Hide clients"
          help="Stores the network instead of the address, and no device name."
        />
        <Toggle
          path="log.full_urls"
          label="Log full URLs of inspected requests"
          help="URLs can contain private information. Normally only the domain is kept."
        />
      </Card>

      <LogServer>
        <Text
          path="log.export.url"
          table="log.export"
          label="Address"
          placeholder="tls://logs.example.com:6514"
          help="Empty sends nothing. For a certificate of your own authority, add it under Authorities."
        />
      </LogServer>

      <Card
        title="DNS rebinding"
        id="settings/rebinding"
        shared="all"
        help="A web page can use a public name that leads to a private address to reach your router and other devices."
      >
        <Toggle
          path="dns.rebind_protection"
          label="Refuse public names that lead to private addresses"
          help="Some services need such names, for example Plex. Names with a record or route still work."
        />
        <div class="halves">
          <Lines
            path="dns.rebind_exceptions"
            label="Domains that may lead to private addresses"
            placeholder="plex.direct"
            help="With their subdomains."
          />
        </div>
      </Card>

      <Card
        title="Certificate authorities"
        id="settings/authorities"
        help="For encrypted upstreams and lists on servers whose certificate comes from your own authority."
      >
        <div class="halves">
          <Lines
            path="server.extra_authorities"
            label="Files with your authorities"
            placeholder="/etc/ampulex/home-ca.pem"
            help="PEM files on this server, trusted in addition to the public authorities. The daemon has to be able to read them."
          />
        </div>
      </Card>

      <Password />
      <Tokens />
      <Pairing>
        <div class="grid">
          <Select
            path="pair.prefer"
            label="Proxy that devices use"
            options={PREFERRED}
            help="With automatic proxy configuration. Devices go to the other one when it does not answer."
          />
          <Num
            path="pair.other_share"
            label="Sites over the other proxy"
            unit="%"
            min={0}
            max={50}
            help="More than 0 divides the work between both."
          />
        </div>
        <Toggle
          path="pair.dhcp"
          label="On an OpenWrt router, name both DNS servers over DHCP"
          help="For the instance from the OpenWrt package. Other routers need both addresses by hand."
        />
        <Lines
          path="pair.addresses"
          label="Shared addresses for DNS"
          placeholder="192.168.1.53"
          help="Free addresses of your network, outside the DHCP range. The instance that works answers there, so devices need no second DNS server. Both need the full build, started as root on Linux."
        />
      </Pairing>
      <Raw hasBackups={capabilities?.proxy ?? false} />
    </>
  );
}

const MEMORY_LIMITS = ['limits.dns_cache', 'limits.lists', 'limits.log_memory'];

/** The sum of the memory limits in the draft, in bytes. */
const useMemoryTotal = () =>
  useStore((s) => MEMORY_LIMITS.reduce((sum, path) => sum + (parseBytes(s.value<string>(path)) ?? 0), 0));

// These two follow the sum on their own, so that typing a limit renders no other field.
function MemorySum({ status }: { status: Status | null }) {
  const total = useMemoryTotal();
  return (
    <>
      The memory limits add up to {bytes(total)}. {status && `${bytes(status.memory.available)} are free.`}
    </>
  );
}

function MemoryWarning({ status }: { status: Status | null }) {
  const total = useMemoryTotal();
  const free = (status?.memory.available ?? 0) + (status?.memory.resident ?? 0);
  if (free === 0 || total <= free) return null;
  return <p class="issue">These limits allow more memory than is free.</p>;
}

/** Asks for the status now and then: what is in use needs no live stream. */
function Limits() {
  const saved = useStore((s) => s.saved);
  const { data: status } = usePolling<Status>('/status', 30, saved);
  const used = (path: string) => status?.memory.limits.find((l) => l.path === path)?.used;
  return (
    <Card title="Limits" id="settings/limits" help={<MemorySum status={status} />}>
      <MemoryWarning status={status} />
      <div class="grid">
        <Size path="limits.dns_cache" label="DNS cache" used={used('limits.dns_cache')} minimum="256KiB" />
        <Size
          path="limits.lists"
          label="Compiled lists"
          used={used('limits.lists')}
          minimum="1MiB"
          help="About 7 MB for each million domains."
        />
        <Size path="limits.list_download" label="Largest list download" minimum="256KiB" />
        <Size
          path="limits.log_memory"
          label="Query log in memory"
          used={used('limits.log_memory')}
          minimum="64KiB"
        />
        <Size
          path="limits.log_disk"
          label="Query log on disk"
          used={used('limits.log_disk')}
          minimum="1MiB, or 0 to never write to disk"
        />
        <Num path="limits.tcp_connections" label="TCP connections" min={16} />
        <Num path="limits.inflight" label="Queries waiting for an answer" min={64} />
        <Num
          path="server.workers"
          label="Worker threads"
          max={255}
          help="0 means one, enough for a home network. Needs a restart."
        />
      </div>
    </Card>
  );
}

function Password() {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [done, setDone] = useState(false);
  return (
    <Card title="Password" id="settings/password" help="Changing it ends all other sessions.">
      {/* A form, so that password managers notice the change. */}
      <form class="filters" onSubmit={(e) => e.preventDefault()}>
        <input
          type="password"
          placeholder="Current password"
          aria-label="Current password"
          autocomplete="current-password"
          value={current}
          onInput={(e) => setCurrent(e.currentTarget.value)}
        />
        <input
          type="password"
          placeholder="New password, at least 8 characters"
          aria-label="New password"
          autocomplete="new-password"
          value={next}
          onInput={(e) => setNext(e.currentTarget.value)}
        />
        <Action
          submit
          disabled={!current || next.length < 8}
          run={async () => {
            await startSession('/password', { current, new: next });
            setCurrent('');
            setNext('');
            setDone(true);
          }}
        >
          Change password
        </Action>
      </form>
      {done && <p role="status">Password changed.</p>}
    </Card>
  );
}

function Tokens() {
  const { data, reload } = usePolling<ApiToken[]>('/tokens', 60);
  const [name, setName] = useState('');
  const [scope, setScope] = useState<TokenScope>('full');
  const [created, setCreated] = useState('');
  // A token of a later version can have a scope that this one does not know.
  const allowed = (token: ApiToken) =>
    TOKEN_SCOPES.find(([value]) => value === token.scope)?.[1] ?? 'Refused: unknown scope';
  return (
    <Card title="API tokens" id="settings/tokens" help="For scripts and monitoring.">
      {data?.length === 0 && <Empty>No tokens.</Empty>}
      <ul class="plain">
        {data?.map((token) => (
          <li key={token.id} class="row">
            <span class="grow">
              {token.name}{' '}
              <span class="muted">
                since {calendarDate(token.created)} · {allowed(token)}
              </span>
            </span>
            <Action
              kind="danger"
              confirm={`Revoke the token “${token.name}”?`}
              run={() => call('DELETE', `/tokens/${token.id}`).then(reload)}
            >
              Revoke
            </Action>
          </li>
        ))}
      </ul>
      {created && (
        <p role="status">
          Copy it now; it is not shown again: <code class="wrap">{created}</code> <Copy text={created} />
        </p>
      )}
      <div class="filters">
        <input
          placeholder="Name"
          aria-label="Name of the token"
          value={name}
          onInput={(e) => setName(e.currentTarget.value)}
        />
        <select
          aria-label="What the token may do"
          value={scope}
          onChange={(e) => setScope(e.currentTarget.value as TokenScope)}
        >
          {TOKEN_SCOPES.map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        <Action
          disabled={!name.trim()}
          run={async () => {
            setCreated((await post<CreatedToken>('/tokens', { name: name.trim(), scope })).token);
            setName('');
            setScope('full');
            reload();
          }}
        >
          Create token
        </Action>
      </div>
    </Card>
  );
}

/** More lines than this would push the editor out of sight. */
const MAX_CHANGES = 30;

/** What an uploaded file would change. */
function Reviewed({ review }: { review: Review }) {
  const { name, changes, missing, error } = review;
  const more = changes.length - MAX_CHANGES;
  if (error)
    return (
      <div class="review" role="status">
        <p>{name} cannot be used as it is. Correct it below, or close it.</p>
        <p class="issue code">{error}</p>
      </div>
    );
  return (
    <div class="review" role="status">
      {changes.length === 0 ? (
        <p>{name} has the settings that are in use.</p>
      ) : (
        <>
          <p>{name} changes these settings once you save it:</p>
          <ul>
            {/* Two records with the same name can have the same line. */}
            {changes.slice(0, MAX_CHANGES).map((change, n) => (
              <li key={`${n} ${change}`}>{change}</li>
            ))}
            {more > 0 && <li>{more} more</li>}
          </ul>
        </>
      )}
      {missing.length > 0 && (
        <>
          <p>It names files that this server does not have or cannot read. Copy them there first:</p>
          <ul>
            {missing.map(({ path, file }) => (
              <li key={path}>
                <code class="wrap">{file}</code> <span class="muted">{path}</span>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

/** The configuration file itself, comments included. Builds without the proxy have no command for backups. */
function Raw({ hasBackups }: { hasBackups: boolean }) {
  const saved = useStore((s) => s.saved);
  const dirty = useStore((s) => s.dirty);
  const file = useStore((s) => s.file);
  const edited = useStore((s) => s.fileEdited);
  const isPrivate = useStore((s) => s.saved !== null && hasPasswords(s.saved));
  // Begins with the button that saves.
  const save = useRef<HTMLDivElement>(null);
  useEffect(() => {
    store.followFile().catch(() => {});
  }, [saved]);
  // Saving or reloading the file loads the configuration, which drops what was not saved.
  const lost = dirty ? 'Unsaved changes of the settings above are lost. Continue?' : '';
  const dropped = edited ? 'Unsaved changes of the text are lost. Continue?' : '';
  // Reloading drops both.
  const both = 'Unsaved changes of the text and of the settings above are lost. Continue?';
  return (
    <Card
      title="Configuration file"
      id="settings/file"
      help={
        <>
          All settings in one file. Invalid content is never applied. The login and the API tokens are not in
          it
          {hasBackups && (
            <>
              , nor is the certificate authority: <code>ampulexd backup</code> on the server saves those too
            </>
          )}
          .{isPrivate && ' Keep a download private: the address of a list has a password in it.'}
        </>
      }
      actions={
        <>
          <Action
            run={async () => {
              const { toml } = await get<RawConfig>('/config/raw');
              download(isPrivate ? 'ampulex-private.toml' : 'ampulex.toml', toml);
            }}
          >
            Download
          </Action>
          <ChooseFile
            accept=".toml"
            confirm={dropped}
            run={async (chosen) => store.reviewFile(await readSettings(chosen))}
          >
            Upload
          </ChooseFile>
        </>
      }
    >
      {file === null ? (
        <Action run={() => store.openFile()}>Edit as text</Action>
      ) : (
        <>
          {file.review?.text === file.text && <Reviewed review={file.review} />}
          <textarea
            class="code"
            aria-label="Configuration file"
            rows={24}
            spellcheck={false}
            value={file.text}
            onInput={(e) => store.editFile(e.currentTarget.value)}
            onKeyDown={(e) => {
              if (!isSaveShortcut(e)) return;
              // Here it means this text, and not the settings above.
              e.preventDefault();
              e.stopPropagation();
              save.current?.querySelector('button')?.click();
            }}
          />
          <div class="actions" ref={save}>
            <Action kind="primary" disabled={!edited} confirm={lost} run={() => store.saveFile()}>
              Save file
            </Action>
            <button
              type="button"
              onClick={() => {
                if (!dropped || window.confirm(dropped)) store.closeFile();
              }}
            >
              Close
            </button>
            <Action confirm={edited && dirty ? both : dropped || lost} run={() => store.reloadFile()}>
              Reload from disk
            </Action>
          </div>
        </>
      )}
    </Card>
  );
}
