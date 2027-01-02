// The card about the server that gets a copy of the query log.
import type { ComponentChildren } from 'preact';
import { useState } from 'preact/hooks';
import type { LogExportStatus, LogExportTestResult } from './api.gen.ts';
import { post } from './api.ts';
import { number } from './format.ts';
import { usePolling, useStore } from './store.ts';
import { Action, Badge, Card, Copy } from './ui.tsx';

/** `children` is the field with the address. */
export function LogServer({ children }: { children: ComponentChildren }) {
  const url = useStore((s) => s.draft?.log.export?.url ?? '');
  const saved = useStore((s) => s.saved?.log.export?.url ?? '');
  const [result, setResult] = useState<(LogExportTestResult & { url: string }) | null>(null);
  const test = async () =>
    setResult({ ...(await post<LogExportTestResult>('/log/export/test', { url })), url });
  const isUdp = url.startsWith('udp://');
  return (
    <Card
      title="Log server"
      id="settings/log-server"
      shared="content"
      help="Sends each new entry of the query log to a syslog server as well. That server decides how long it keeps them: deleting entries here does not delete them there."
      actions={
        url && (
          <Action key={url} run={test}>
            Send a test entry
          </Action>
        )
      }
    >
      <div class="halves">{children}</div>
      {(isUdp || url.startsWith('tcp://')) && (
        <p class="issue">
          Not encrypted: everyone on the way to the server can read which names your devices ask for.
        </p>
      )}
      {result?.url === url && (
        <div role="status">
          {result.ok ? (
            <p class="help">
              {isUdp ? 'Sent. UDP does not say if it arrived.' : 'Sent.'} Look for this on the server:{' '}
              <code class="wrap">{result.message}</code> <Copy text={result.message} />
            </p>
          ) : (
            <p class="issue">Failed: {result.error}</p>
          )}
        </div>
      )}
      {saved && <ExportState key={saved} url={saved} />}
    </Card>
  );
}

/** Asks only while there is a server. */
function ExportState({ url }: { url: string }) {
  const { data } = usePolling<LogExportStatus>('/log/export', 5);
  if (!data || data.state === 'off') return null;
  const [kind, label] = {
    connecting: ['plain', 'Connecting'] as const,
    connected: ['good', url.startsWith('udp://') ? 'Sending' : 'Connected'] as const,
    failed: ['bad', 'Not connected'] as const,
  }[data.state];
  return (
    <p>
      <Badge kind={kind}>{label}</Badge>{' '}
      <span class="muted">
        {number(data.sent)} sent, {number(data.waiting)} waiting, {number(data.dropped)} dropped
      </span>
      {data.error && <span class="issue block"> {data.error}</span>}
    </p>
  );
}
